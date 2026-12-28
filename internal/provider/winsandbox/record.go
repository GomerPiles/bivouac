package winsandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/GomerPiles/bivouac/internal/provider"
)

// record is <Dir>/<instance name>.json.
type record struct {
	Name         string            `json:"name"`
	SandboxID    string            `json:"sandbox_id"`
	Staged       bool              `json:"staged"`
	StartPending bool              `json:"start_pending"`
	BootID       string            `json:"boot_id,omitempty"`
	Meta         provider.Metadata `json:"meta"`
}

// An interrupted wsb start can take effect after teardown observed an
// empty slot. Keep its GUID after unstaging and expose it again only if
// listed. No elapsed timeout proves the request can no longer complete.
func (r record) visible(running bool) bool {
	return !r.StartPending || r.Staged || running
}

func (r record) previousBoot(boot string) bool {
	return boot != "" && r.BootID != "" && r.BootID != boot
}

// Forget only unstaged intents whose dispatch cannot survive a host reboot.
func (p *Provider) prunePending() error {
	if p.boot == "" {
		return nil
	}
	p.startMu.Lock()
	defer p.startMu.Unlock()
	records, err := p.records()
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.Meta.ControllerID == p.opts.ControllerID && rec.StartPending && !rec.Staged && rec.previousBoot(p.boot) {
			if err := p.remove(rec.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// The shared host budget needs a fresh wsb inventory only when this provider
// could own a guest after its ordinary reservation was released.
func (p *Provider) MayStartLate() bool {
	records, err := p.records()
	if err != nil {
		return true
	}
	for _, rec := range records {
		if rec.Meta.ControllerID == p.opts.ControllerID && !rec.Staged {
			return true
		}
	}
	return false
}

const maxRecord = 4096

func makeRecordDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return errors.New("winsandbox record directory is not a plain directory")
	}
	return nil
}

func (p *Provider) prefix() string { return "bivouac-" + p.opts.Name + "-" }

// managed also keeps record file names plain: lowercase letters, digits and
// dashes, since Windows file names are case-insensitive.
func (p *Provider) managed(name string) bool {
	id, ok := strings.CutPrefix(name, p.prefix())
	return ok && id != "" && len(id) <= 64 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// load reads name's record. A missing record is ErrNotFound.
func (p *Provider) load(name string) (record, error) {
	if !p.managed(name) {
		return record{}, provider.ErrNotOwned
	}
	root, err := os.OpenRoot(p.opts.Dir)
	if err != nil {
		return record{}, err
	}
	defer func() { _ = root.Close() }()
	file := name + ".json"
	fi, err := root.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, provider.ErrNotFound
	}
	if err != nil {
		return record{}, err
	}
	if !fi.Mode().IsRegular() {
		return record{}, errors.New("winsandbox record is not a regular file")
	}
	f, err := root.Open(file)
	if err != nil {
		return record{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil || len(data) > maxRecord {
		return record{}, errors.New("winsandbox record exceeds bound or is unreadable")
	}
	var rec record
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&rec) != nil || !errors.Is(decoder.Decode(&struct{}{}), io.EOF) ||
		rec.Name != name || !validGUID(rec.SandboxID) || rec.Meta.ControllerID == "" || p.prefix()+rec.Meta.InstanceID != name ||
		(rec.BootID != "" && (len(rec.BootID) != 32 || strings.Trim(rec.BootID, "0123456789abcdef") != "")) {
		return record{}, errors.New("invalid winsandbox record")
	}
	return rec, nil
}

// owned loads a record carrying this controller's ID.
func (p *Provider) owned(name string) (record, error) {
	rec, err := p.load(name)
	if err == nil && rec.Meta.ControllerID != p.opts.ControllerID {
		err = provider.ErrNotOwned
	}
	return rec, err
}

// create refuses to replace an existing record.
func (p *Provider) create(rec record) error {
	root, err := os.OpenRoot(p.opts.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(rec.Name + ".json"); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("winsandbox record already exists")
	}
	return p.save(rec)
}

// save replaces the record atomically through an exclusively created file.
func (p *Provider) save(rec record) error {
	if !p.managed(rec.Name) || !validGUID(rec.SandboxID) {
		return errors.New("invalid winsandbox record")
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(p.opts.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file := rec.Name + ".json"
	if err := root.Remove(file + ".new"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(file+".new", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return root.Rename(file+".new", file)
}

func (p *Provider) remove(name string) error {
	root, err := os.OpenRoot(p.opts.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(name + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// records loads every record. One unreadable record fails the whole list:
// its sandbox could otherwise look foreign or free.
func (p *Provider) records() ([]record, error) {
	root, err := os.OpenRoot(p.opts.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return nil, err
	}
	var out []record
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !p.managed(name) {
			continue
		}
		rec, err := p.load(name)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// validGUID accepts only wsb's lowercase 8-4-4-4-12 form.
func validGUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := range len(id) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if id[i] != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdef", rune(id[i])) {
			return false
		}
	}
	return true
}

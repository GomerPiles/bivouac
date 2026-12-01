//go:build !windows

package winsandbox

import "errors"

func ReadPool() (Pool, error) { return Pool{}, errors.New("kernel pool measurement requires Windows") }

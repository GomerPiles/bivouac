package linuxguest

// CrosvmScratchBytes is the size of the Crosvm guest's raw scratch disk (vdb).
// The provider creates the sparse file and the guest refuses any other size.
const CrosvmScratchBytes = 64 << 30

package util

import (
  "os"
  "path/filepath"
  "github.com/golang/glog"
  "io"
)

func AtomicWriteFile(fpath string, reader io.Reader) error {
  parentDir := filepath.Dir(fpath)
  tmpFile, err := os.CreateTemp(parentDir, "*.tmp")
  if err != nil {
    glog.Errorln("failed to write, couldn't create tmp file:", err.Error())
    return err
  }
  defer tmpFile.Close()

  bytesCopied, err := io.Copy(tmpFile, reader)
  if err != nil {
    glog.Errorf("copied '%d' bytes before error: %s",
      bytesCopied, err.Error())
    return err
  }

  // Flush to disk
  if err := tmpFile.Sync(); err != nil {
    glog.Errorln("Failed to flush tmp file:", err.Error())
    if rmErr := os.Remove(tmpFile.Name()); rmErr != nil {
      glog.Errorln("Failed to remove tmp file:", rmErr.Error())
    }
    return err
  }

  // Replace the original file with the temporary file.
  if err := os.Rename(tmpFile.Name(), fpath); err != nil {
    glog.Errorln("Failed to rename tmp file:", err.Error())
    if rmErr := os.Remove(tmpFile.Name()); rmErr != nil {
      glog.Errorln("Failed to remove tmp file:", rmErr.Error())
    }
    return err
  }

  // Can't rm tmpFile after this point as some other thread
  // could have reused the name.
  return nil
}

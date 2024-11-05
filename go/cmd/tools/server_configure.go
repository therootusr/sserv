package main

import (
  "sserv/pkg/util"
  "github.com/golang/glog"
  "os"
  "path/filepath"
  "fmt"
  "io"
  "strings"
)

func createOrCheckEmptyDir(dir string) error {
  // Check if the directory exists
  dirEnt, err := os.Stat(dir)
  if err == nil {
    if !dirEnt.IsDir() {
      return fmt.Errorf("%s is not a directory", dir)
    }

    glog.Infoln("Directory already exists. Checking if it's empty", dir)

    f, err := os.Open(dir)
    if err != nil {
      wErr := fmt.Errorf("error opening dir %q: %w", dir, err)
      glog.Errorln(wErr.Error())
      return wErr
    }
    defer f.Close()

    _, err = f.Readdirnames(1)
    if err == io.EOF {
      return nil
    }

    wErr := fmt.Errorf("dir %q may not empty: %w", dir, err)
    glog.Errorln(wErr.Error())
    return wErr
  }

  if !os.IsNotExist(err) {
    return fmt.Errorf("failed to create directory: %w", err)
  }

  // perms strict enough?
  err = os.MkdirAll(dir, 0740)
  if err != nil {
    return fmt.Errorf("failed to create directory: %w", err)
  }

  glog.Infoln("Directory created:", dir)
  return nil
}

// Can use argon2 hashing instead; selectable via a flag.
// Though, it would be more expensive and thus, would increase server latency.
// Also, argon2 requires a salt, so either salt's constant or there's multiple
// level of hashing: f(filepath) -> hash1 -> func(hash1) -> argon2-hash
func hashFilepath(filepath string) string {
  return util.Sum([]byte(filepath))
}

func configure(inDir, outDir, urlDirnameRoot string, password []byte) {
  if err := createOrCheckEmptyDir(outDir); err != nil {
    panic(err)
  }

  dek := util.GenKey32()

  count := 0
  visitFn := func(fpath string) error {
    // Encrypt file below may create files under the dir being walked.
    // However, filepath.Walk doesn't seem to react to live changes; still
    // need to find documentation addressing this.

    startIdx := strings.Index(fpath, urlDirnameRoot)
    if startIdx == -1 {
      panic(fmt.Sprintf("url dirname root %q not found: %s",
        urlDirnameRoot, fpath))
    }

    // [http.request.URL.Path] starts with a leading "/".
    urlPath := "/" + fpath[startIdx:]
    targetFpath := filepath.Join(outDir, hashFilepath(urlPath))

    if err := util.EncryptFile(fpath, targetFpath, dek); err != nil {
      glog.Errorf("Failed to encrypt file %q: %s", fpath, err.Error())
      return err
    }

    glog.Infof("OK: %s -> %s", urlPath, targetFpath)
    count += 1
    return nil
  }

  if err := util.ParallelWalk(inDir, 4, visitFn); err != nil {
    glog.Errorln("file walk failed:", err.Error())
    panic(err)
  }

  glog.Infof("Processed %d files:", count)

  err := saveSec(outDir, password, dek)
  if err != nil {
    // TODO: cleanup
    glog.Errorln("failed to save sec:", err)
    panic(err)
  }
}

func saveSec(parentDir string, password, dek []byte) error {
  dekFilepath := filepath.Join(parentDir, util.SecF())
  glog.Infoln("sec file:", dekFilepath)
  dekFile, err := os.Create(dekFilepath)
  if err != nil {
    wErr := fmt.Errorf("failed to open sec file: %w", err)
    glog.Errorln(wErr.Error())
    return wErr
  }
  defer dekFile.Close()

  hasher := util.NewHasher()
  salt := util.SecureBytes(16)
  kek := hasher.Hash(salt, password)
  sec, err := util.EncryptBytes(dek, kek)
  if err != nil {
    wErr := fmt.Errorf("failed to encrypt sec: %w", err)
    glog.Errorln(wErr.Error())
    return wErr
  }

  sec = append(salt, sec...)

  if _, err := dekFile.Write(sec); err != nil {
    wErr := fmt.Errorf("failed to write sec file: %w", err)
    glog.Errorln(wErr.Error())
    return wErr
  }

  if err := dekFile.Sync(); err != nil {
    wErr := fmt.Errorf("failed to sync to sec file: %w", err)
    glog.Errorln(wErr.Error())
    return wErr
  }

  return nil
}

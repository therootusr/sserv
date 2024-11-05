package util

// Derived from: https://go.dev/blog/pipelines/bounded.go
// Parallel file walker with bounded parallelism.

import (
  "path/filepath"
  "errors"
  "sync"
  "os"
)

// walkFiles starts a goroutine to walk the directory tree at root and send the
// path of each regular file on the returned channel.  It sends the result of
// the walk on the error channel.  If done is closed, walkFiles abandons
// its work.
func walkFiles(done <-chan struct{}, root string) (<-chan string,
  <-chan error) {
  paths := make(chan string)
  errChan := make(chan error, 1)
  go func() {
    // Close the paths channel after Walk returns.
    defer close(paths)
    visitFn := func(path string, dirEnt os.FileInfo, err error) error {
      if err != nil {
        return err
      }
      if !dirEnt.Mode().IsRegular() {
        return nil
      }
      select {
      case paths <- path:
      case <-done:
        return errors.New("walk canceled")
      }
      return nil
    }
    // No select needed for this send, since errChan is buffered.
    errChan <- filepath.Walk(root, visitFn)
  }()
  return paths, errChan
}

// work reads path names from paths and sends digests of the corresponding
// files on c until either paths or done is closed.
func work(done <-chan struct{}, paths <-chan string, resChan chan<- error,
  visitFn func(path string) error) {
  for path := range paths {
    select {
    case resChan <- visitFn(path):
    case <-done:
      return
    }
  }
}

type VisitFn func(path string) error

// ParallelWalk reads all the files in the file tree rooted at root and invokes
// visitFn for each Regular File under root. If the directory walk
// fails or visitFn operation fails, ParallelWalk returns an error.
// In that case, ParallelWalk doesn't wait for inflight operations to complete.
func ParallelWalk(root string, parallelism int, visitFn VisitFn) error {
  // clos the done channel while returning; might be done before
  // receiving all the values from resChan and errChan.
  done := make(chan struct{})
  defer close(done)

  paths, errChan := walkFiles(done, root)

  // Start a fixed number of goroutines to read and digest files.
  resChan := make(chan error)
  var wg sync.WaitGroup
  // Assert acceptable range for parallelism?
  wg.Add(parallelism)
  for i := 0; i < parallelism; i++ {
    go func() {
      work(done, paths, resChan, visitFn)
      wg.Done()
    }()
  }

  // Close the resChan, once work is complete.
  go func() {
    wg.Wait()
    close(resChan)
  }()

  // End of pipeline.

  for err := range resChan {
    // This behaviour can be parameterized if we don't wanna fail fast.
    if err != nil {
      return err
    }
  }

  // Check whether the Walk failed.
  if err := <-errChan; err != nil {
    return err
  }

  return nil
}

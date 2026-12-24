//go:build !windows

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/siml1ght/Hy2-Next/hynext"
)

func startReloadWatcher(usersFile string, defaultPSK []byte, store *hynext.UserStore) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			if err := store.ReplaceFromFile(usersFile, defaultPSK); err != nil {
				log.Printf("hynext-server: SIGHUP reload %s failed: %v", usersFile, err)
			} else {
				log.Printf("hynext-server: SIGHUP reloaded %s (users=%d)", usersFile, store.Count())
			}
		}
	}()
}

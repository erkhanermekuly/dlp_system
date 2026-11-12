package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"

	"universitydlp/internal/seal"
)

// sealCommand encrypts backups (ТЗ 2.1, SC-03):
//
//	dlp-backup-report keygen --out /etc/university-dlp/backup.key       a new key (kept apart from the backups)
//	pg_dump ... | dlp-backup-report seal --key-file K > dlp.dump.sealed  encrypt standard input to standard output
//	dlp-backup-report open --key-file K < dlp.dump.sealed | pg_restore   decrypt
//
// --in and --out name files instead of the standard streams. open writes to a temporary file next to --out and
// renames it only when the whole archive proved intact, so a damaged archive never leaves a half restored dump.
func sealCommand(command string, args []string) int {
	flags := flag.NewFlagSet("dlp-backup-report "+command, flag.ContinueOnError)
	keyFile := flags.String("key-file", os.Getenv("DLP_BACKUP_KEY_FILE"), "backup key file (or DLP_BACKUP_KEY_FILE)")
	in := flags.String("in", "", "input file (default: standard input)")
	out := flags.String("out", "", "output file (default: standard output)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "dlp-backup-report "+command+":", err)
		return 1
	}
	if command == "keygen" {
		if *out == "" {
			fmt.Fprintln(os.Stderr, "dlp-backup-report keygen: --out is required")
			return 2
		}
		text, err := seal.NewKey()
		if err != nil {
			return fail(err)
		}
		file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(err) // an existing key is never overwritten: the backups made with it would be lost
		}
		defer file.Close()
		if _, err := file.WriteString(text); err != nil {
			return fail(err)
		}
		fmt.Fprintln(os.Stderr, "key written to "+*out+"; keep a copy apart from the backups: without it they cannot be read")
		return 0
	}
	if *keyFile == "" {
		fmt.Fprintln(os.Stderr, "dlp-backup-report "+command+": --key-file (or DLP_BACKUP_KEY_FILE) is required")
		return 2
	}
	key, err := seal.ReadKey(*keyFile)
	if err != nil {
		return fail(err)
	}
	var reader io.Reader = bufio.NewReaderSize(os.Stdin, 1<<20)
	if *in != "" {
		file, err := os.Open(*in)
		if err != nil {
			return fail(err)
		}
		defer file.Close()
		reader = bufio.NewReaderSize(file, 1<<20)
	}
	var writer io.Writer = os.Stdout
	var target *os.File
	temporary := ""
	if *out != "" {
		temporary = *out + ".partial"
		target, err = os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return fail(err)
		}
		writer = target
	}
	buffered := bufio.NewWriterSize(writer, 1<<20)
	var n int64
	if command == "seal" {
		n, err = seal.Seal(buffered, reader, key)
	} else {
		n, err = seal.Open(buffered, reader, key)
	}
	if err == nil {
		err = buffered.Flush()
	}
	if target != nil {
		if cerr := target.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(temporary, *out)
		}
		if err != nil {
			_ = os.Remove(temporary)
		}
	}
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "dlp-backup-report %s: %d bytes\n", command, n)
	return 0
}

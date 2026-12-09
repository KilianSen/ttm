package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Where Claude Code keeps its global state. CLAUDE_CONFIG_DIR moves both.
func claudeJSONPath() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, ".claude.json")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude.json")
}

func claudeProjectsDir() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "projects")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude", "projects")
}

// trustKeys: the spellings Claude Code may use for a path in ~/.claude.json.
func trustKeys(dir string) []string {
	keys := []string{dir}
	if runtime.GOOS == "windows" {
		keys = append(keys, filepath.ToSlash(dir))
	}
	return keys
}

func readClaudeJSON() (map[string]any, error) {
	b, err := os.ReadFile(claudeJSONPath())
	if err != nil {
		return nil, fmt.Errorf("cannot read %s (is Claude Code installed and logged in on this PC?): %w", claudeJSONPath(), err)
	}
	// UseNumber: keep Claude's numbers exactly (float64 would round large integers
	// when we write the file back).
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var d map[string]any
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("%s: %w", claudeJSONPath(), err)
	}
	if d == nil {
		return nil, fmt.Errorf("%s: not a JSON object", claudeJSONPath())
	}
	return d, nil
}

// trustedBy returns the directory (dir itself or an ancestor) whose trust covers dir, or "".
// Verified on Claude Code 2.1.341: trusting a parent folder covers all folders below it.
func trustedBy(dir string) string {
	d, err := readClaudeJSON()
	if err != nil {
		return ""
	}
	projects, _ := d["projects"].(map[string]any)
	for p := dir; ; {
		for _, k := range trustKeys(p) {
			if e := projectEntry(projects, k); e != nil && e["hasTrustDialogAccepted"] == true {
				return p
			}
		}
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
	}
}

// trustDir marks dir (and everything below it) as trusted for Claude Code.
// This is exactly what answering "yes" to Claude's trust prompt in that folder records.
// Only ever called on the user's explicit request (--trust / `ttm trust`).
func trustDir(dir string) error {
	for attempt := 0; attempt < 5; attempt++ {
		d, err := readClaudeJSON()
		if err != nil {
			return err
		}
		projects, _ := d["projects"].(map[string]any)
		if projects == nil {
			projects = map[string]any{}
			d["projects"] = projects
		}
		k := trustKeys(dir)[len(trustKeys(dir))-1] // Windows: forward slashes, like Claude
		if e := projectEntry(projects, k); e != nil {
			e["hasTrustDialogAccepted"] = true
		} else {
			projects[k] = map[string]any{"hasTrustDialogAccepted": true}
		}
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil || len(b) < 2 {
			return fmt.Errorf("refusing to rewrite %s: %v", claudeJSONPath(), err)
		}
		if err := writeFileAtomic(claudeJSONPath(), b, 0o600); err != nil {
			if attempt < 4 {
				time.Sleep(200 * time.Millisecond) // Windows: file briefly locked by claude
				continue
			}
			return err
		}
		// A running Claude process may rewrite the file at the same moment; verify it stuck.
		time.Sleep(300 * time.Millisecond)
		if trustedBy(dir) != "" {
			return nil
		}
	}
	return fmt.Errorf("could not persist trust for %s (Claude kept overwriting %s)", dir, claudeJSONPath())
}

// projectEntry finds a project's entry; Windows paths compare case-insensitively
// and with either slash.
func projectEntry(projects map[string]any, key string) map[string]any {
	if e, ok := projects[key].(map[string]any); ok {
		return e
	}
	if runtime.GOOS == "windows" {
		norm := strings.ToLower(filepath.ToSlash(key))
		for k, v := range projects {
			if strings.ToLower(filepath.ToSlash(k)) == norm {
				if e, ok := v.(map[string]any); ok {
					return e
				}
			}
		}
	}
	return nil
}

func transcriptDir(dir string) string {
	return filepath.Join(claudeProjectsDir(), projRe.ReplaceAllString(dir, "-"))
}

// hasTranscripts: any saved conversation for dir (cheap; no parsing).
func hasTranscripts(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(transcriptDir(dir), "*.jsonl"))
	return len(m) > 0
}

// ---- transcripts (conversation history on disk) ----

type Transcript struct {
	ID       string
	Modified time.Time
	Title    string
}

var projRe = regexp.MustCompile(`[^a-zA-Z0-9]`)

func transcriptsFor(dir string) []Transcript {
	pdir := transcriptDir(dir)
	ents, _ := os.ReadDir(pdir)
	var out []Transcript
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		t := Transcript{ID: strings.TrimSuffix(e.Name(), ".jsonl"), Modified: info.ModTime()}
		t.Title = transcriptTitle(filepath.Join(pdir, e.Name()))
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified.After(out[j].Modified) })
	return out
}

// transcriptTitle: a custom/AI title if present, else the first user message.
func transcriptTitle(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	first := ""
	for i := 0; sc.Scan() && i < 2000; i++ {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		for _, k := range []string{"customTitle", "aiTitle", "summary"} {
			if s, ok := m[k].(string); ok && s != "" && (m["type"] == "custom-title" || m["type"] == "ai-title" || m["type"] == "summary") {
				return oneLine(s)
			}
		}
		if first == "" && m["type"] == "user" {
			if msg, ok := m["message"].(map[string]any); ok {
				switch c := msg["content"].(type) {
				case string:
					first = c
				case []any:
					for _, p := range c {
						if pm, ok := p.(map[string]any); ok && pm["type"] == "text" {
							first, _ = pm["text"].(string)
							break
						}
					}
				}
			}
		}
	}
	return oneLine(first)
}

func oneLine(s string) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > 70 {
		return string(r[:67]) + "..."
	}
	return string(r)
}

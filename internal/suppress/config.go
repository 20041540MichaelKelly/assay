package suppress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/20041540MichaelKelly/assay/internal/finding"
)

// Config is the settings file, .assay.json.
type Config struct {
	Pass    string                      // "A" "B" "C" "D"; default "C"
	Exclude []string                    // path patterns, see Excluded
	Off     map[string]bool             // rules set to "off"
	Levels  map[string]finding.Severity // rules given another severity
	Accept  map[string]bool             // fingerprints approved by review
}

// DefaultConfig is what applies without a settings file.
func DefaultConfig() Config {
	return Config{
		Pass:   "C",
		Off:    map[string]bool{},
		Levels: map[string]finding.Severity{},
		Accept: map[string]bool{},
	}
}

// ReadConfig reads the settings. Anything it does not understand is an error,
// and then the defaults come back with it.
func ReadConfig(b []byte) (Config, error) {
	c := DefaultConfig()
	if len(bytes.TrimSpace(b)) == 0 {
		return c, nil
	}
	err := object(b, func(name string, v json.RawMessage) error {
		switch name {
		case "pass":
			return c.setPass(v)
		case "exclude":
			return list(name, v, c.addExclude)
		case "rules":
			err := object(v, c.setRule)
			if err != nil {
				return fmt.Errorf("rules: %w", err)
			}
			return nil
		case "accept":
			return list(name, v, c.addAccept)
		}
		return fmt.Errorf("unknown field %s", short(name))
	})
	if err != nil {
		return DefaultConfig(), fmt.Errorf("settings: %w", err)
	}
	return c, nil
}

func (c *Config) setPass(v json.RawMessage) error {
	var s string
	if err := text("pass", v, &s); err != nil {
		return err
	}
	switch s {
	case "A", "B", "C", "D", "a", "b", "c", "d":
		c.Pass = strings.ToUpper(s)
		return nil
	}
	return fmt.Errorf("pass: %s is not a grade to pass with (want A, B, C or D)", short(s))
}

func (c *Config) setRule(name string, v json.RawMessage) error {
	id, ok := ruleID(name)
	if !ok {
		return fmt.Errorf("%s is not a rule (want a letter and 3 digits, such as R101)", short(name))
	}
	if _, twice := c.Levels[id]; twice || c.Off[id] {
		return fmt.Errorf("%s is set twice", id)
	}
	var level string
	if err := text(id, v, &level); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(level), "off") {
		if isSecret(id) {
			return fmt.Errorf("%s finds secrets and cannot be off (another severity is allowed)", id)
		}
		c.Off[id] = true
		return nil
	}
	sev, err := finding.ParseSeverity(level)
	if err != nil {
		return fmt.Errorf("%s: %s is not a level (want off, info, low, medium, high or critical)", id, short(level))
	}
	c.Levels[id] = sev
	return nil
}

func (c *Config) addExclude(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("exclude: a pattern is empty")
	}
	if excludesAll(p) {
		return fmt.Errorf("exclude: %s would exclude everything", short(p))
	}
	c.Exclude = append(c.Exclude, p)
	return nil
}

func (c *Config) addAccept(id string) error {
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		return fmt.Errorf("accept: %s is not a fingerprint (want 16 lower-case hex digits)", short(id))
	}
	c.Accept[id] = true
	return nil
}

// object reads one JSON object with nothing after it. encoding/json alone would
// take "PASS" for "pass" and let the last of two equal names win; here both are
// errors, so that what a reviewer reads is what applies.
func object(b []byte, each func(name string, value json.RawMessage) error) error {
	var whole json.RawMessage
	if err := json.Unmarshal(b, &whole); err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(whole))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return fmt.Errorf("%s is not a JSON object", short(string(whole)))
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return fmt.Errorf("not valid JSON: %w", err)
		}
		name, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return fmt.Errorf("%s: not valid JSON: %w", short(name), err)
		}
		if seen[name] {
			return fmt.Errorf("%s is there twice", short(name))
		}
		seen[name] = true
		if err := each(name, v); err != nil {
			return err
		}
	}
	return nil
}

func text(name string, v json.RawMessage, into *string) error {
	var s *string
	if json.Unmarshal(v, &s) != nil || s == nil {
		return fmt.Errorf("%s: %s is not text", name, short(string(v)))
	}
	*into = *s
	return nil
}

func list(name string, v json.RawMessage, each func(string) error) error {
	var items []json.RawMessage
	if json.Unmarshal(v, &items) != nil || items == nil {
		return fmt.Errorf("%s: %s is not a list", name, short(string(v)))
	}
	for _, item := range items {
		var s string
		if err := text(name, item, &s); err != nil {
			return err
		}
		if err := each(s); err != nil {
			return err
		}
	}
	return nil
}

package foxlogin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Labels are the labels of a user, an invitation or a session token, by label key.
//
//	labels := foxlogin.Labels{
//		"store": foxlogin.Label("kadikoy"),
//		"roles": foxlogin.LabelList("owner", "staff"),
//	}
type Labels map[string]LabelValue

// StringLabels turns a map of single values into Labels.
func StringLabels(m map[string]string) Labels {
	out := make(Labels, len(m))
	for k, v := range m {
		out[k] = Label(v)
	}
	return out
}

// LabelValue is the value of one label: a string, or a list of strings (a label group with
// selection "multiple" holds a list). In JSON it is a string or an array of strings. The zero
// value is the empty string.
type LabelValue struct {
	values []string
	list   bool
}

// Label is a label with one value.
func Label(value string) LabelValue {
	return LabelValue{values: []string{value}}
}

// LabelList is a label with a list of values; the list may be empty.
func LabelList(values ...string) LabelValue {
	return LabelValue{values: append([]string{}, values...), list: true}
}

// IsList reports whether the label is a list of values.
func (v LabelValue) IsList() bool { return v.list }

// Value returns the single value; ok is false when the label is a list.
func (v LabelValue) Value() (value string, ok bool) {
	if v.list {
		return "", false
	}
	if len(v.values) == 0 {
		return "", true
	}
	return v.values[0], true
}

// Values returns every value: one element for a single value, the elements of a list.
func (v LabelValue) Values() []string {
	if !v.list && len(v.values) == 0 {
		return []string{""}
	}
	return append([]string{}, v.values...)
}

// Has reports whether the label is value or its list has value.
func (v LabelValue) Has(value string) bool {
	for _, s := range v.Values() {
		if s == value {
			return true
		}
	}
	return false
}

// String returns the single value, or the values of a list joined with ", ".
func (v LabelValue) String() string {
	return strings.Join(v.Values(), ", ")
}

// MarshalJSON writes a string or an array of strings.
func (v LabelValue) MarshalJSON() ([]byte, error) {
	if v.list {
		if v.values == nil {
			return []byte("[]"), nil
		}
		return json.Marshal(v.values)
	}
	s, _ := v.Value()
	return json.Marshal(s)
}

// UnmarshalJSON reads a string or an array of strings; anything else is an error.
func (v *LabelValue) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '[' {
		values := []string{}
		if err := json.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("foxlogin: a label is a string or a list of strings: %w", err)
		}
		for _, raw := range splitsNull(data) {
			if raw {
				return fmt.Errorf("foxlogin: a label is a string or a list of strings: null in the list")
			}
		}
		*v = LabelValue{values: values, list: true}
		return nil
	}
	if len(data) == 0 || data[0] != '"' {
		return fmt.Errorf("foxlogin: a label is a string or a list of strings, got %s", data)
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	*v = Label(s)
	return nil
}

// splitsNull reports, per element of a JSON array, whether it is null (encoding/json decodes
// a null into "" without an error).
func splitsNull(data []byte) []bool {
	var items []json.RawMessage
	if json.Unmarshal(data, &items) != nil {
		return nil
	}
	out := make([]bool, len(items))
	for i, item := range items {
		out[i] = bytes.Equal(bytes.TrimSpace(item), []byte("null"))
	}
	return out
}

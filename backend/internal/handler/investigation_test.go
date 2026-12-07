package handler

import "testing"

func TestSafeCSV(t *testing.T) {
	for _, value := range []string{"=1+1", "  +cmd", "\tordinary", "\rfirst", "\ufeff@cell", "－expression"} {
		if safeCSV(value) != "'"+value {
			t.Errorf("unescaped spreadsheet expression %q", value)
		}
	}
	if safeCSV("value,quoted") != "value,quoted" {
		t.Fatal("CSV simple value was changed")
	}
}

// Tests du décodeur de journald. Les entrées sont fictives, mais leur forme suit celle de « journalctl -o json »
// (src/shared/logs-show.c de systemd) : valeurs en texte, liste d'octets si non imprimable, null si trop longue.
package journald

import (
	"reflect"
	"testing"
	"time"
)

// TestDecoder : l'heure exacte (à la microseconde), la source, et les champs lisibles par leur nom.
func TestDecoder(t *testing.T) {
	e, err := Decoder([]byte(`{"__REALTIME_TIMESTAMP":"1766253600250001","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"bonjour","_UID":"1000"}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2025, 12, 20, 18, 0, 0, 250_001_000, time.UTC); !e.Heure.Equal(want) {
		t.Errorf("Heure = %v, attendu %v", e.Heure, want)
	}
	if v, _ := e.Champ("_UID"); e.Source != "journald" || v != "1000" {
		t.Errorf("Source = %q, _UID = %v", e.Source, v)
	}
}

// TestDecoderValeurs : les formes que peut prendre une valeur dans la sortie de journalctl.
func TestDecoderValeurs(t *testing.T) {
	cas := []struct {
		nom, json string
		attendu   any
	}{
		{"texte", `"sudo"`, "sudo"},
		{"octets", `[115,117,27,100,111]`, "su\x1bdo"},
		{"octets hors UTF-8", `[255,97]`, "\xffa"},
		{"champ répété", `["a","b"]`, []any{"a", "b"}},
		{"champ répété, dont un en octets", `["a",[98,7]]`, []any{"a", "b\a"}},
		{"pas des octets", `[1,256]`, []any{1.0, 256.0}},
		{"pas des entiers", `[1.5]`, []any{1.5}},
		{"liste vide", `[]`, []any{}},
		{"trop long sans -a", `null`, nil},
	}
	for _, c := range cas {
		e, err := Decoder([]byte(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":` + c.json + `}`))
		if err != nil {
			t.Errorf("%s : %v", c.nom, err)
			continue
		}
		if v, _ := e.Champ("MESSAGE"); !reflect.DeepEqual(v, c.attendu) {
			t.Errorf("%s : MESSAGE = %#v, attendu %#v", c.nom, v, c.attendu)
		}
	}
}

// TestDecoderRefuse : une ligne cassée ou sans heure crédible est une erreur, jamais une panique.
func TestDecoderRefuse(t *testing.T) {
	for _, ligne := range []string{`{`, `null`, `[]`, `{}`, `{"__REALTIME_TIMESTAMP":1766253600250001}`,
		`{"__REALTIME_TIMESTAMP":"0"}`, `{"__REALTIME_TIMESTAMP":"-5"}`, `{"__REALTIME_TIMESTAMP":"100000000000000001"}`} {
		if _, err := Decoder([]byte(ligne)); err == nil {
			t.Errorf("%s : acceptée", ligne)
		}
	}
}

// TestResume : l'unité dont parle systemd passe avant celle du programme, et un message piégé est échappé.
func TestResume(t *testing.T) {
	const debut = `{"__REALTIME_TIMESTAMP":"1766253600000000",`
	for ligne, attendu := range map[string]string{
		`"SYSLOG_IDENTIFIER":"systemd","_SYSTEMD_UNIT":"init.scope","UNIT":"a.service","MESSAGE":"\u001b[31mrouge"}`: `"systemd" "a.service" "\x1b[31mrouge"`,
		`"_SYSTEMD_UNIT":"user@1000.service","USER_UNIT":"b.service","MESSAGE":null}`:                                `"-" "b.service" "-"`,
		`"_SYSTEMD_UNIT":"sshd.service"}`: `"-" "sshd.service" "-"`,
	} {
		e, err := Decoder([]byte(debut + ligne))
		if err != nil {
			t.Fatal(err)
		}
		if got := Resume(e); got != "2025-12-20T18:00:00Z "+attendu {
			t.Errorf("Resume = %s, attendu %s", got, attendu)
		}
	}
}

package main

import (
	"encoding/json"
	"testing"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
)

func TestNewLogEvent(t *testing.T) {
	const fields = `"timestamp":"1970-01-01T00:00:00Z","node":"node1","namespace":"ns1","pod":"pod1","container":"fpm","binary":"/usr/sbin/php-fpm","arguments":"-F"`

	tests := map[string]struct {
		flags string
		want  string
	}{
		"executed":               {flags: "execve clone", want: `{` + fields + `}`},
		"no flags":               {flags: "", want: `{` + fields + `}`},
		"existing":               {flags: "procFS", want: `{` + fields + `,"existing":true}`},
		"existing, other flags":  {flags: "procFS truncArgs inInitTree", want: `{` + fields + `,"existing":true}`},
		"not a whole flag match": {flags: "procFSOther", want: `{` + fields + `}`},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(newLogEvent(&tetragon.GetEventsResponse{
				NodeName: "node1",
				Event: &tetragon.GetEventsResponse_ProcessExec{
					ProcessExec: &tetragon.ProcessExec{
						Process: &tetragon.Process{
							Binary:    "/usr/sbin/php-fpm",
							Arguments: "-F",
							Flags:     tt.flags,
							Pod: &tetragon.Pod{
								Namespace: "ns1",
								Name:      "pod1",
								Container: &tetragon.Container{Name: "fpm"},
							},
						},
					},
				},
			}))
			if err != nil {
				t.Fatalf("failed to marshal event: %v", err)
			}

			if got := string(b); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

package autostart

import (
	"encoding/xml"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestTaskXML(t *testing.T) {
	const exe = `C:\Users\Вася & Co\VPN.exe`
	text, err := taskXML(exe, "S-1-5-21-1")
	if err != nil {
		t.Fatal(err)
	}
	var task struct {
		Command  string `xml:"Actions>Exec>Command"`
		RunLevel string `xml:"Principals>Principal>RunLevel"`
		Battery  string `xml:"Settings>DisallowStartIfOnBatteries"`
		Unplug   string `xml:"Settings>StopIfGoingOnBatteries"`
		Limit    string `xml:"Settings>ExecutionTimeLimit"`
	}
	body := strings.TrimPrefix(text, `<?xml version="1.0" encoding="UTF-16"?>`)
	if err := xml.Unmarshal([]byte(body), &task); err != nil {
		t.Fatal(err)
	}
	if task.Command != exe || task.RunLevel != "HighestAvailable" || task.Battery != "false" || task.Unplug != "false" || task.Limit != "PT0S" {
		t.Errorf("unexpected task: %+v", task)
	}
}

// TestCreateTask registers a real task, so it runs only on a disposable CI machine.
func TestCreateTask(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes Task Scheduler")
	}
	const name = "VibeVPN_test"
	defer exec.Command("schtasks", "/Delete", "/TN", name, "/F").Run()
	if err := createTask(name, `C:\Windows\System32\cmd.exe`, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("schtasks", "/Query", "/TN", name, "/XML").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, want := range []string{"<DisallowStartIfOnBatteries>false", "<StopIfGoingOnBatteries>false", "<ExecutionTimeLimit>PT0S", "HighestAvailable"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("task has no %s:\n%s", want, out)
		}
	}
}

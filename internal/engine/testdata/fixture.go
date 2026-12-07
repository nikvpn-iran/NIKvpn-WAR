// This executable helper deliberately speaks no proxy protocol. Engine tests
// use it to exercise lifecycle and cleanup without downloading upstream tools.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(3)
		}
		defer listener.Close()
		os.WriteFile("child-address.txt", []byte(listener.Addr().String()), 0600)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}
	config, err := os.ReadFile("xray-client.json")
	if err != nil {
		os.Exit(4)
	}
	var value map[string]any
	if json.Unmarshal(config, &value) != nil {
		os.Exit(5)
	}
	secret := ""
	if outbounds, ok := value["outbounds"].([]any); ok && len(outbounds) > 0 {
		if outbound, ok := outbounds[0].(map[string]any); ok {
			if settings, ok := outbound["settings"].(map[string]any); ok {
				if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
					server, _ := servers[0].(map[string]any)
					secret, _ = server["password"].(string)
				}
			}
		}
	}
	fmt.Print("password=")
	fmt.Println(secret)
	if secret == "exit-seven" {
		os.Exit(7)
	}
	if secret == "spawn-child" {
		executable, _ := os.Executable()
		cmd := exec.Command(executable, "child")
		cmd.Dir, _ = os.Getwd()
		if cmd.Start() != nil {
			os.Exit(6)
		}
		os.WriteFile(filepath.Join(cmd.Dir, "child-pid.txt"), []byte(fmt.Sprint(cmd.Process.Pid)), 0600)
	}
	for {
		time.Sleep(time.Second)
	}
}

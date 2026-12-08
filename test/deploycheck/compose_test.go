package deploycheck

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

type composeConfig struct {
	Services map[string]composeService
	Networks map[string]struct {
		Internal bool
	}
	Volumes map[string]struct {
		Driver     string
		DriverOpts map[string]string `json:"driver_opts"`
	}
	Secrets map[string]struct {
		File string
	}
}

type composeService struct {
	User        string
	ReadOnly    bool     `json:"read_only"`
	SecurityOpt []string `json:"security_opt"`
	CapDrop     []string `json:"cap_drop"`
	Tmpfs       []string
	PidsLimit   int             `json:"pids_limit"`
	MemoryLimit json.RawMessage `json:"mem_limit"`
	Init        bool
	Restart     string
	StopGrace   string `json:"stop_grace_period"`
	Image       string
	Environment map[string]string
	ExtraHosts  []string                              `json:"extra_hosts"`
	DependsOn   map[string]struct{ Condition string } `json:"depends_on"`
	Networks    map[string]json.RawMessage
	Logging     struct {
		Driver  string
		Options map[string]string
	}
	Ulimits struct {
		Core *struct{ Soft, Hard int }
	}
	Healthcheck struct{ Test []string }
	Ports       []struct {
		HostIP    string `json:"host_ip"`
		Published string
		Target    int
	}
	Volumes []struct {
		Type, Source, Target string
		ReadOnly             bool `json:"read_only"`
	}
	Secrets []struct{ Source string }
}

func TestComposeEngineHardening(t *testing.T) {
	t.Run("requires database password", func(t *testing.T) {
		output, err := composeCommand(t, "", "").CombinedOutput()
		if err == nil || !strings.Contains(string(output), "WK_DB_PASSWORD") {
			t.Fatalf("config without password: error = %v, output = %s", err, output)
		}
	})
	config := readConfig(t, "")
	db := config.Services["wk-db"]
	if len(db.Ports) != 0 || len(db.Networks) != 1 || db.Networks["wk-core"] == nil ||
		!strings.HasPrefix(db.Image, "postgres:16-alpine@sha256:") || db.Restart != "unless-stopped" ||
		db.Environment["POSTGRES_PASSWORD"] != "test-db-password" ||
		!strings.Contains(strings.Join(db.Healthcheck.Test, " "), "pg_isready") {
		t.Fatal("database settings differ from the deployment contract")
	}
	if len(db.Volumes) != 1 || db.Volumes[0].Source != "wk-pgdata" {
		t.Fatal("database must use the named data volume")
	}
	if !config.Networks["wk-core"].Internal || config.Networks["wk-egress"].Internal {
		t.Fatal("database and egress networks have incorrect isolation")
	}
	engine := config.Services["wk-engine"]
	if len(engine.Networks) != 2 || engine.Networks["wk-core"] == nil || engine.Networks["wk-egress"] == nil {
		t.Fatal("engine must use only wk-core and wk-egress")
	}
	if len(engine.Ports) != 1 || engine.Ports[0].HostIP != "127.0.0.1" || engine.Ports[0].Target != 8080 {
		t.Fatal("engine port must be published only on loopback")
	}
	if engine.User != "10001:10001" || !engine.ReadOnly || !engine.Init || engine.PidsLimit != 512 ||
		strings.Trim(string(engine.MemoryLimit), "\"") != "8589934592" || engine.StopGrace != "40s" ||
		engine.Restart != "unless-stopped" || !slices.Equal(engine.CapDrop, []string{"ALL"}) ||
		!slices.Contains(engine.SecurityOpt, "no-new-privileges:true") ||
		engine.Ulimits.Core == nil || engine.Ulimits.Core.Soft != 0 || engine.Ulimits.Core.Hard != 0 ||
		!slices.Contains(engine.Tmpfs, "/tmp:rw,noexec,nosuid,nodev,size=64m") {
		t.Fatal("engine hardening settings differ from the deployment contract")
	}
	if engine.DependsOn["wk-db"].Condition != "service_healthy" ||
		(!slices.Contains(engine.ExtraHosts, "host.docker.internal=host-gateway") &&
			!slices.Contains(engine.ExtraHosts, "host.docker.internal:host-gateway")) {
		t.Fatal("engine startup order or host gateway is incorrect")
	}
	if engine.Image != "whiteknight:local" || len(engine.Secrets) != 1 ||
		engine.Secrets[0].Source != "wk_operators" ||
		!strings.HasSuffix(config.Secrets["wk_operators"].File, "/deploy/secrets/operators.yaml") ||
		engine.Environment["WK_OPERATORS_FILE"] != "/run/secrets/wk_operators" ||
		engine.Environment["WK_DATABASE_URL"] != "postgres://whiteknight:test-db-password@wk-db:5432/whiteknight?sslmode=disable" {
		t.Fatal("engine database or operator configuration is incorrect")
	}
	var dataBind, pricingBind bool
	for _, volume := range engine.Volumes {
		dataBind = dataBind || (volume.Type == "bind" && volume.Target == "/var/lib/whiteknight" && volume.Source == "/wk-compose-test-data" && !volume.ReadOnly)
		pricingBind = pricingBind || (volume.Type == "bind" && volume.Target == "/etc/whiteknight/pricing.yaml" && volume.ReadOnly)
	}
	if !dataBind || !pricingBind {
		t.Fatal("engine data or pricing mount is incorrect")
	}
	for name, service := range config.Services {
		if service.Logging.Driver != "json-file" || service.Logging.Options["max-size"] != "10m" || service.Logging.Options["max-file"] != "5" {
			t.Errorf("%s does not rotate logs", name)
		}
	}
}

func TestComposeTLSProfile(t *testing.T) {
	if _, active := readConfig(t, "").Services["wk-proxy"]; active {
		t.Fatal("proxy is active without the tls profile")
	}
	proxy := readConfig(t, "tls").Services["wk-proxy"]
	if !strings.HasPrefix(proxy.Image, "caddy:2@sha256:") || len(proxy.Networks) != 1 ||
		proxy.Networks["wk-egress"] == nil || len(proxy.Ports) != 1 ||
		proxy.Ports[0].HostIP != "0.0.0.0" || proxy.Ports[0].Published != "8443" || proxy.Ports[0].Target != 8443 {
		t.Fatal("TLS proxy image, network or published port is incorrect")
	}
	for _, volume := range proxy.Volumes {
		if volume.Target == "/certs" && volume.ReadOnly {
			return
		}
	}
	t.Fatal("TLS certificates must be mounted read-only")
}

func TestComposeE2E(t *testing.T) {
	t.Run("fake llm mode", func(t *testing.T) {
		config := readComposeConfig(t, "wk-e2e", []string{
			"deploy/compose.yaml",
			"deploy/compose.targets.yaml",
			"deploy/compose.e2e.yaml",
		}, "", nil)

		engine, ok := config.Services["wk-engine"]
		if !ok {
			t.Fatal("wk-engine service missing from E2E config")
		}
		if len(engine.Ports) != 0 {
			t.Fatalf("wk-engine must not publish ports in E2E config, got %+v", engine.Ports)
		}
		if len(engine.Networks) == 0 {
			t.Fatal("wk-engine must be attached to internal E2E networks")
		}
		for netName := range engine.Networks {
			netCfg, exists := config.Networks[netName]
			if !exists {
				t.Fatalf("network %q not defined in E2E config", netName)
			}
			if !netCfg.Internal {
				t.Fatalf("wk-engine network %q must be internal in fake-LLM E2E mode", netName)
			}
		}

		var dataVolumeName string
		for _, vol := range engine.Volumes {
			if vol.Target == "/var/lib/whiteknight" {
				if vol.Type != "volume" {
					t.Fatalf("data mount type = %q, want tmpfs volume", vol.Type)
				}
				dataVolumeName = vol.Source
			}
		}
		if dataVolumeName == "" {
			t.Fatal("missing /var/lib/whiteknight volume mount on wk-engine")
		}
		volCfg, exists := config.Volumes[dataVolumeName]
		if !exists {
			t.Fatalf("data volume %q not defined", dataVolumeName)
		}
		opts := volCfg.DriverOpts["o"]
		if volCfg.Driver != "local" || volCfg.DriverOpts["type"] != "tmpfs" ||
			!strings.Contains(opts, "noexec") || !strings.Contains(opts, "uid=10001") {
			t.Fatalf("data volume %q must be noexec tmpfs owned by 10001, got %+v", dataVolumeName, volCfg)
		}

		canary, ok := config.Services["wk-e2e-canary"]
		if !ok {
			t.Fatal("wk-e2e-canary service missing from E2E config")
		}
		if len(canary.Networks) != 1 || canary.Networks["wk-e2e-canary"] == nil {
			t.Fatalf("wk-e2e-canary must attach only to wk-e2e-canary, got %+v", canary.Networks)
		}
		if !config.Networks["wk-e2e-canary"].Internal {
			t.Fatal("wk-e2e-canary network must be internal")
		}
	})

	t.Run("real llm mode", func(t *testing.T) {
		config := readComposeConfig(t, "wk-e2e", []string{
			"deploy/compose.yaml",
			"deploy/compose.targets.yaml",
			"deploy/compose.e2e.yaml",
			"deploy/compose.e2e-real-llm.yaml",
		}, "", []string{
			"E2E_LLM_BASE_URL=http://host.docker.internal:8000/v1",
			"E2E_LLM_MODEL=qwen3",
		})
		if _, active := config.Services["wk-fake-llm"]; active {
			t.Fatal("wk-fake-llm must not be active in real LLM mode")
		}
		engine := config.Services["wk-engine"]
		if len(engine.Ports) != 0 {
			t.Fatalf("wk-engine must not publish ports in real LLM mode, got %+v", engine.Ports)
		}
		if engine.Networks["wk-egress"] == nil {
			t.Fatal("wk-engine must attach to wk-egress in real LLM mode")
		}
		if engine.Environment["WK_LLM_BASE_URL"] != "http://host.docker.internal:8000/v1" ||
			engine.Environment["WK_LLM_MODEL"] != "qwen3" {
			t.Fatalf("unexpected real LLM env: %+v", engine.Environment)
		}
	})
}

func readConfig(t *testing.T, profile string) composeConfig {
	t.Helper()
	return readComposeConfig(t, "whiteknight", []string{"deploy/compose.yaml"}, profile, nil)
}

func readComposeConfig(t *testing.T, project string, files []string, profile string, extraEnv []string) composeConfig {
	t.Helper()
	output, err := composeCommandFiles(t, project, files, profile, "test-db-password", extraEnv).Output()
	if err != nil {
		t.Fatalf("read compose config: %v", err)
	}
	var config composeConfig
	if err := json.Unmarshal(output, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func composeCommand(t *testing.T, profile, password string) *exec.Cmd {
	t.Helper()
	return composeCommandFiles(t, "whiteknight", []string{"deploy/compose.yaml"}, profile, password, nil)
}

func composeCommandFiles(t *testing.T, project string, files []string, profile, password string, extraEnv []string) *exec.Cmd {
	t.Helper()
	args := []string{"compose", "-p", project}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	args = append(args, "--env-file", "deploy/.env.example")
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	args = append(args, "config", "--format", "json")
	cmd := exec.CommandContext(t.Context(), "docker", args...) //nolint:gosec // fixed docker compose invocation with repository compose files
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(),
		"COMPOSE_PROFILES=",
		"WK_DB_PASSWORD="+password,
		"WK_DATA_DIR=/wk-compose-test-data",
		"WK_KEKS=k1:test",
		"WK_ACTIVE_KEK_ID=k1",
		"WK_IMAGE_TAG=local",
		"WK_PUBLISH_PORT=8080",
		"WK_TLS_BIND=0.0.0.0",
		"WK_TLS_PORT=8443",
		"WK_ENGINE_MEM_LIMIT=8g",
		"WK_DEPLOY_OPERATORS_FILE=./secrets/operators.yaml",
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	return cmd
}

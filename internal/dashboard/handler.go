package dashboard

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/collector"
	"github.com/jiin/picky/internal/config"
	"github.com/jiin/picky/internal/security"
)

// Dashboard serves a lightweight web status page.
type Dashboard struct {
	hostname      string
	engine        *alert.Engine
	mu            sync.RWMutex
	thresholds    config.ThresholdsConfig
	metricStore   *collector.MetricStore
	dockerScanner *security.DockerScanner
	startedAt     time.Time
}

func New(hostname string, engine *alert.Engine, thresholds config.ThresholdsConfig, store *collector.MetricStore, docker *security.DockerScanner) *Dashboard {
	return &Dashboard{
		hostname:      hostname,
		engine:        engine,
		thresholds:    thresholds,
		metricStore:   store,
		dockerScanner: docker,
		startedAt:     time.Now(),
	}
}

// UpdateThresholds safely replaces thresholds at runtime.
func (d *Dashboard) UpdateThresholds(t config.ThresholdsConfig) {
	d.mu.Lock()
	d.thresholds = t
	d.mu.Unlock()
}

// Handler returns an http.Handler with all dashboard routes.
func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/api/metrics", d.handleAPIMetrics)
	mux.HandleFunc("/api/metrics/history", d.handleAPIMetricsHistory)
	mux.HandleFunc("/api/alerts", d.handleAPIAlerts)
	mux.HandleFunc("/api/containers", d.handleAPIContainers)
	mux.HandleFunc("/health", d.handleHealth)
	mux.HandleFunc("/healthz", d.handleHealthz)
	return mux
}

// ListenAndServe starts the dashboard HTTP server and shuts it down when ctx is cancelled.
func (d *Dashboard) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:         addr,
		Handler:      d.Handler(),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	log.Info().Str("addr", addr).Msg("dashboard started")

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func (d *Dashboard) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"uptime":   time.Since(d.startedAt).String(),
		"hostname": d.hostname,
	})
}

// handleHealthz returns a minimal health check for external uptime monitors.
func (d *Dashboard) handleHealthz(w http.ResponseWriter, r *http.Request) {
	uptime := time.Since(d.startedAt)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"status":         "ok",
		"uptime_seconds": int(uptime.Seconds()),
		"hostname":       d.hostname,
	})
}

func (d *Dashboard) handleAPIMetrics(w http.ResponseWriter, r *http.Request) {
	metrics := d.engine.LatestMetrics()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(metrics)
}

func (d *Dashboard) handleAPIMetricsHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if d.metricStore == nil {
		w.Write([]byte("{}"))
		return
	}
	limit := 360 // default: 1h at 10s intervals
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	json.NewEncoder(w).Encode(d.metricStore.RecentHistory(limit))
}

func (d *Dashboard) handleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	history := d.engine.AlertHistory()
	if history == nil {
		history = []alert.AlertEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
}

func (d *Dashboard) handleAPIContainers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if d.dockerScanner == nil {
		w.Write([]byte("[]"))
		return
	}
	containers, err := d.dockerScanner.ListContainers(r.Context())
	if err != nil {
		log.Warn().Err(err).Msg("failed to list containers for dashboard")
		w.Write([]byte("[]"))
		return
	}
	json.NewEncoder(w).Encode(containers)
}

type indexData struct {
	Hostname       string
	Uptime         string
	OverallStatus  string
	Metrics        []indexMetric
	Alerts         []indexAlert
	SecurityEvents []indexAlert
	UpdatedAt      string
	Thresholds     config.ThresholdsConfig
}

type indexMetric struct {
	Name    string
	Value   string
	Unit    string
	Class   string
	Percent float64
}

type indexAlert struct {
	Time     string
	Severity string
	Metric   string
	Message  string
	Class    string
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	metrics := d.engine.LatestMetrics()
	history := d.engine.AlertHistory()

	d.mu.RLock()
	thresholds := d.thresholds
	d.mu.RUnlock()

	data := indexData{
		Hostname:      d.hostname,
		Uptime:        time.Since(d.startedAt).Round(time.Second).String(),
		OverallStatus: "ok",
		UpdatedAt:     time.Now().Format("15:04:05"),
		Thresholds:    thresholds,
	}

	for _, name := range collector.MetricOrder {
		if m, ok := metrics[name]; ok {
			cls := d.metricClass(name, m.Value)
			data.Metrics = append(data.Metrics, indexMetric{
				Name:    collector.MetricDisplayName(name),
				Value:   collector.FormatMetricValue(m),
				Unit:    m.Unit,
				Class:   cls,
				Percent: metricPercent(name, m.Value),
			})
			// Track worst status.
			if cls == "critical" && data.OverallStatus != "critical" {
				data.OverallStatus = "critical"
			} else if cls == "warning" && data.OverallStatus == "ok" {
				data.OverallStatus = "warning"
			}
		}
	}

	// Split alerts: last 20, most recent first. Separate security from metric alerts.
	start := 0
	if len(history) > 20 {
		start = len(history) - 20
	}
	for i := len(history) - 1; i >= start; i-- {
		a := history[i]
		entry := indexAlert{
			Time:     a.Timestamp.Format("01/02 15:04:05"),
			Severity: a.Severity.String(),
			Metric:   a.Metric,
			Message:  a.Message,
			Class:    severityClass(a.Severity),
		}
		if a.Severity == alert.SECURITY {
			data.SecurityEvents = append(data.SecurityEvents, entry)
			if data.OverallStatus != "critical" {
				data.OverallStatus = "warning"
			}
		} else {
			data.Alerts = append(data.Alerts, entry)
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := indexTemplate.Execute(w, data); err != nil {
		log.Error().Err(err).Msg("dashboard template error")
	}
}

func (d *Dashboard) metricClass(name string, value float64) string {
	d.mu.RLock()
	t := d.thresholds
	d.mu.RUnlock()

	var warn, crit float64
	switch name {
	case "cpu_usage":
		warn, crit = t.CPU.Warning, t.CPU.Critical
	case "memory_usage":
		warn, crit = t.Memory.Warning, t.Memory.Critical
	case "disk_usage":
		warn, crit = t.Disk.Warning, t.Disk.Critical
	case "inode_usage":
		warn, crit = t.Inode.Warning, t.Inode.Critical
	case "swap_usage":
		warn, crit = t.Swap.Warning, t.Swap.Critical
	case "cpu_temp":
		warn, crit = t.Temperature.Warning, t.Temperature.Critical
	case "load_1m":
		return "ok" // Load is ratio-based, not directly comparable.
	default:
		warn, crit = 70, 90
	}
	if value >= crit {
		return "critical"
	}
	if value >= warn {
		return "warning"
	}
	return "ok"
}

// metricPercent returns a 0-100 value for the progress bar width.
func metricPercent(name string, value float64) float64 {
	switch name {
	case "cpu_usage", "memory_usage", "disk_usage", "swap_usage", "inode_usage":
		if value > 100 {
			return 100
		}
		return value
	case "cpu_temp":
		// Scale: 0°C = 0%, 100°C = 100%.
		if value > 100 {
			return 100
		}
		return value
	default:
		return 0
	}
}

func severityClass(s alert.Severity) string {
	switch s {
	case alert.CRITICAL:
		return "critical"
	case alert.WARNING:
		return "warning"
	case alert.SECURITY:
		return "security"
	default:
		return "info"
	}
}

var indexTemplate = template.Must(template.New("index").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Picky - {{.Hostname}}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px;max-width:1200px;margin:0 auto}

/* Header */
.header{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px;flex-wrap:wrap;gap:12px}
.header-left{display:flex;align-items:center;gap:12px}
.header h1{font-size:22px;color:#f8fafc;white-space:nowrap}
.header-right{display:flex;align-items:center;gap:16px}
.status-dot{width:12px;height:12px;border-radius:50%;display:inline-block;flex-shrink:0}
.status-dot.ok{background:#4ade80;box-shadow:0 0 8px #4ade8066}
.status-dot.warning{background:#fbbf24;box-shadow:0 0 8px #fbbf2466}
.status-dot.critical{background:#f87171;box-shadow:0 0 8px #f8717166;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
.meta{font-size:12px;color:#64748b;text-align:right}
.meta span{color:#94a3b8}
#ago{color:#94a3b8}

/* Notification Toggle */
.notif-toggle{background:#334155;border:none;color:#94a3b8;padding:5px 10px;border-radius:6px;font-size:12px;cursor:pointer;white-space:nowrap;transition:background .2s,color .2s}
.notif-toggle.on{background:#065f46;color:#6ee7b7}
.notif-toggle:hover{background:#475569}

/* Metric Cards */
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin-bottom:24px}
.card{background:#1e293b;border-radius:8px;padding:14px 16px;position:relative;overflow:hidden;border-left:3px solid #334155;transition:border-color .3s;cursor:pointer}
.card:hover{background:#253347}
.card.ok{border-left-color:#4ade80}
.card.warning{border-left-color:#fbbf24}
.card.critical{border-left-color:#f87171}
.card .label{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#94a3b8;margin-bottom:6px}
.card .value{font-size:26px;font-weight:700;position:relative;z-index:1}
.card .unit{font-size:13px;color:#94a3b8;font-weight:400}
.card.ok .value{color:#4ade80}
.card.warning .value{color:#fbbf24}
.card.critical .value{color:#f87171}
.bar{position:absolute;bottom:0;left:0;height:3px;border-radius:0 2px 0 0;transition:width .6s ease}
.bar.ok{background:#4ade8033}
.bar.warning{background:#fbbf2444}
.bar.critical{background:#f8717144}
.spark{margin-top:8px;height:32px;width:100%}
.spark svg{width:100%;height:100%}
.spark path{fill:none;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round}
.card.ok .spark path{stroke:#4ade8066}
.card.warning .spark path{stroke:#fbbf2466}
.card.critical .spark path{stroke:#f8717166}

/* Modal */
.modal-overlay{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.7);z-index:100;justify-content:center;align-items:center}
.modal-overlay.active{display:flex}
.modal{background:#1e293b;border-radius:12px;padding:24px;width:90%;max-width:700px;position:relative}
.modal-close{position:absolute;top:12px;right:16px;background:none;border:none;color:#94a3b8;font-size:20px;cursor:pointer}
.modal-close:hover{color:#f8fafc}
.modal h3{font-size:16px;color:#f8fafc;margin-bottom:16px}
.modal-range{display:flex;gap:8px;margin-bottom:16px}
.modal-range button{background:#334155;border:none;color:#94a3b8;padding:4px 12px;border-radius:4px;font-size:12px;cursor:pointer}
.modal-range button.active{background:#3b82f6;color:#fff}
.chart-container{position:relative}
.chart-tooltip{position:absolute;display:none;background:#0f172a;border:1px solid #475569;border-radius:4px;padding:6px 10px;font-size:12px;color:#e2e8f0;pointer-events:none;white-space:nowrap;z-index:10}

/* Containers */
.container-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px}
.container-card{background:#0f172a;border-radius:6px;padding:12px;display:flex;align-items:center;gap:10px}
.container-badge{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.container-badge.running{background:#4ade80}
.container-badge.exited,.container-badge.dead{background:#f87171}
.container-badge.paused,.container-badge.restarting{background:#fbbf24}
.container-name{font-size:13px;font-weight:600;color:#e2e8f0}
.container-status{font-size:11px;color:#64748b}

/* Filter bar */
.filter-bar{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap;align-items:center}
.filter-btn{background:#334155;border:none;color:#94a3b8;padding:4px 10px;border-radius:4px;font-size:11px;cursor:pointer;text-transform:uppercase;font-weight:600}
.filter-btn.active{background:#3b82f6;color:#fff}
.filter-btn:hover{background:#475569}
.filter-search{background:#0f172a;border:1px solid #334155;color:#e2e8f0;padding:5px 10px;border-radius:4px;font-size:12px;width:180px}
.filter-search::placeholder{color:#475569}

/* Sections */
.sections{display:grid;grid-template-columns:1fr;gap:16px}
.section{background:#1e293b;border-radius:8px;padding:18px 20px}
.section h2{font-size:13px;text-transform:uppercase;letter-spacing:.5px;color:#94a3b8;margin-bottom:12px;display:flex;align-items:center;gap:8px}
.section h2 .count{background:#334155;color:#cbd5e1;font-size:11px;padding:1px 7px;border-radius:10px}
.section h2 .icon{font-size:15px}

/* Tables */
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:8px 10px;color:#64748b;border-bottom:1px solid #334155;font-size:11px;text-transform:uppercase;font-weight:600}
td{padding:8px 10px;border-bottom:1px solid #1e293b44}
tr:hover td{background:#ffffff06}
.sev{padding:2px 8px;border-radius:3px;font-size:11px;font-weight:600;white-space:nowrap}
.sev.critical{background:#991b1b;color:#fecaca}
.sev.warning{background:#92400e;color:#fef08a}
.sev.security{background:#581c87;color:#e9d5ff}
.sev.info{background:#1e40af;color:#bfdbfe}
.empty{color:#475569;font-style:italic;padding:20px 0;text-align:center}
.msg-cell{max-width:400px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

/* Responsive */
@media(max-width:640px){
  body{padding:12px}
  .header{flex-direction:column;align-items:flex-start}
  .header-right{flex-direction:column;align-items:flex-start}
  .meta{text-align:left}
  .grid{grid-template-columns:repeat(2,1fr);gap:8px}
  .card .value{font-size:22px}
  .section{padding:14px}
  table{font-size:12px}
  th,td{padding:6px}
  .msg-cell{max-width:180px}
  .hide-mobile{display:none}
  .modal{width:95%;padding:16px}
  .container-grid{grid-template-columns:1fr}
}
@media(max-width:380px){
  .grid{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div class="header">
  <div class="header-left">
    <span class="status-dot {{.OverallStatus}}"></span>
    <h1>Picky &mdash; {{.Hostname}}</h1>
  </div>
  <div class="header-right">
    <button class="notif-toggle" id="notif-toggle" title="Browser push notifications">Notify OFF</button>
    <div class="meta">
      Uptime: <span>{{.Uptime}}</span><br>
      Updated: <span id="updated-time">{{.UpdatedAt}}</span> &middot; <span id="ago">0s ago</span>
    </div>
  </div>
</div>

<div class="grid" id="metrics-grid">
  {{range .Metrics}}
  <div class="card {{.Class}}" data-metric="{{.Name}}">
    <div class="label">{{.Name}}</div>
    <div class="value">{{.Value}}<span class="unit">{{.Unit}}</span></div>
    <div class="spark"></div>
    {{if .Percent}}<div class="bar {{.Class}}" style="width:{{printf "%.0f" .Percent}}%"></div>{{end}}
  </div>
  {{end}}
</div>

<div class="sections">
  <div class="section" id="containers-section">
    <h2><span class="icon">&#x1F4E6;</span> Containers <span class="count" id="container-count">0</span></h2>
    <div class="container-grid" id="container-grid">
      <p class="empty">Loading...</p>
    </div>
  </div>

  {{if .SecurityEvents}}
  <div class="section" id="security-section">
    <h2><span class="icon">&#x26A0;</span> Security Events <span class="count">{{len .SecurityEvents}}</span></h2>
    <table>
      <tr><th>Time</th><th>Severity</th><th class="hide-mobile">Source</th><th>Message</th></tr>
      {{range .SecurityEvents}}
      <tr>
        <td>{{.Time}}</td>
        <td><span class="sev {{.Class}}">{{.Severity}}</span></td>
        <td class="hide-mobile">{{.Metric}}</td>
        <td class="msg-cell">{{.Message}}</td>
      </tr>
      {{end}}
    </table>
  </div>
  {{end}}

  <div class="section" id="alerts-section">
    <h2><span class="icon">&#x1F514;</span> Recent Alerts {{if .Alerts}}<span class="count">{{len .Alerts}}</span>{{end}}</h2>
    <div class="filter-bar" id="alert-filter-bar">
      <button class="filter-btn active" data-filter="all">All</button>
      <button class="filter-btn" data-filter="critical">Critical</button>
      <button class="filter-btn" data-filter="warning">Warning</button>
      <button class="filter-btn" data-filter="security">Security</button>
      <button class="filter-btn" data-filter="info">Info</button>
      <input class="filter-search" id="alert-search" type="text" placeholder="Search alerts...">
    </div>
    {{if .Alerts}}
    <table id="alerts-table">
      <tr><th>Time</th><th>Severity</th><th class="hide-mobile">Metric</th><th>Message</th></tr>
      {{range .Alerts}}
      <tr>
        <td>{{.Time}}</td>
        <td><span class="sev {{.Class}}">{{.Severity}}</span></td>
        <td class="hide-mobile">{{.Metric}}</td>
        <td class="msg-cell">{{.Message}}</td>
      </tr>
      {{end}}
    </table>
    {{else}}
    <p class="empty">No alerts</p>
    {{end}}
  </div>
</div>

<!-- Chart modal -->
<div class="modal-overlay" id="chart-modal">
  <div class="modal">
    <button class="modal-close" id="chart-close">&times;</button>
    <h3 id="chart-title">Metric</h3>
    <div class="modal-range" id="chart-range">
      <button data-hours="1">1h</button>
      <button data-hours="6">6h</button>
      <button data-hours="24" class="active">24h</button>
    </div>
    <div class="chart-container">
      <svg id="chart-svg" width="100%" height="300" viewBox="0 0 600 300"></svg>
      <div class="chart-tooltip" id="chart-tooltip"></div>
    </div>
  </div>
</div>

<script>
(function(){
  var lastUpdate = Date.now();
  var historyData = {};
  var fullHistoryData = {};
  var allAlerts = [];
  var prevAlertIds = {};
  var currentFilter = 'all';
  var currentSearch = '';

  // -- Push Notification --
  var notifEnabled = localStorage.getItem('picky_notif') === 'on';
  var notifBtn = document.getElementById('notif-toggle');

  function updateNotifBtn(){
    if(notifEnabled){notifBtn.textContent='Notify ON';notifBtn.className='notif-toggle on'}
    else{notifBtn.textContent='Notify OFF';notifBtn.className='notif-toggle'}
  }
  updateNotifBtn();

  notifBtn.addEventListener('click', function(){
    if(!notifEnabled){
      if('Notification' in window){
        Notification.requestPermission().then(function(perm){
          if(perm==='granted'){notifEnabled=true;localStorage.setItem('picky_notif','on');updateNotifBtn()}
        });
      }
    } else {
      notifEnabled=false;localStorage.setItem('picky_notif','off');updateNotifBtn();
    }
  });

  function playAlertSound(){
    try{
      var ctx=new(window.AudioContext||window.webkitAudioContext)();
      var o=ctx.createOscillator();var g=ctx.createGain();
      o.connect(g);g.connect(ctx.destination);
      o.frequency.value=880;o.type='sine';
      g.gain.setValueAtTime(0.3,ctx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.01,ctx.currentTime+0.3);
      o.start(ctx.currentTime);o.stop(ctx.currentTime+0.3);
    }catch(e){}
  }

  function checkNewAlerts(alerts){
    if(!notifEnabled) return;
    var newIds={};
    for(var i=0;i<alerts.length;i++){
      var a=alerts[i];
      var id=a.timestamp+a.metric+a.severity;
      newIds[id]=true;
      if(!prevAlertIds[id]&&(a.severity==='CRITICAL'||a.severity==='SECURITY')){
        try{new Notification('Picky Alert',{body:'['+a.severity+'] '+a.message,tag:id})}catch(e){}
        playAlertSound();
      }
    }
    prevAlertIds=newIds;
  }

  // -- "Updated X seconds ago" counter --
  setInterval(function(){
    var sec = Math.round((Date.now() - lastUpdate) / 1000);
    var el = document.getElementById('ago');
    if(el) el.textContent = sec + 's ago';
  }, 1000);

  // -- AJAX polling every 10 seconds --
  setInterval(function(){
    fetch('/api/metrics').then(function(r){return r.json()}).then(function(metrics){
      updateMetrics(metrics);
      lastUpdate = Date.now();
      var el = document.getElementById('updated-time');
      if(el) el.textContent = new Date().toLocaleTimeString('en-GB',{hour12:false});
    }).catch(function(){});
    fetch('/api/alerts').then(function(r){return r.json()}).then(function(alerts){
      allAlerts=alerts;
      checkNewAlerts(alerts);
      renderFilteredAlerts();
    }).catch(function(){});
    fetch('/api/metrics/history').then(function(r){return r.json()}).then(function(hist){
      historyData=hist;
      renderSparklines(hist);
    }).catch(function(){});
  }, 10000);

  // Immediate alert fetch so filters work before first poll.
  fetch('/api/alerts').then(function(r){return r.json()}).then(function(alerts){
    allAlerts=alerts;
    renderFilteredAlerts();
  }).catch(function(){});

  // Container polling every 30 seconds.
  function pollContainers(){
    fetch('/api/containers').then(function(r){return r.json()}).then(function(c){
      renderContainers(c);
    }).catch(function(){});
  }
  pollContainers();
  setInterval(pollContainers, 30000);

  var metricOrder = ['cpu_usage','memory_usage','disk_usage','swap_usage','cpu_temp','load_1m','inode_usage'];
  var metricNames = {cpu_usage:'CPU',memory_usage:'Memory',disk_usage:'Disk',swap_usage:'Swap',cpu_temp:'Temperature',load_1m:'Load (1m)',inode_usage:'Inode'};
  var thresholds = {
    cpu_usage:[{{.Thresholds.CPU.Warning}},{{.Thresholds.CPU.Critical}}],
    memory_usage:[{{.Thresholds.Memory.Warning}},{{.Thresholds.Memory.Critical}}],
    disk_usage:[{{.Thresholds.Disk.Warning}},{{.Thresholds.Disk.Critical}}],
    inode_usage:[{{.Thresholds.Inode.Warning}},{{.Thresholds.Inode.Critical}}],
    swap_usage:[{{.Thresholds.Swap.Warning}},{{.Thresholds.Swap.Critical}}],
    cpu_temp:[{{.Thresholds.Temperature.Warning}},{{.Thresholds.Temperature.Critical}}]
  };

  function cls(name, val){
    if(name==='load_1m') return 'ok';
    var t=thresholds[name];
    if(!t) return 'ok';
    if(val>=t[1]) return 'critical';
    if(val>=t[0]) return 'warning';
    return 'ok';
  }
  function pct(name, val){
    if(name==='load_1m') return 0;
    return Math.min(val, 100);
  }
  function fmt(name, m){
    var u=m.unit||'';
    if(u==='%'||u==='\u00b0C') return m.value.toFixed(1);
    if(u==='GB') return m.value.toFixed(2)+' GB';
    return m.value.toFixed(2);
  }

  function updateMetrics(metrics){
    var grid = document.getElementById('metrics-grid');
    if(!grid) return;
    var html = '';
    var worst = 'ok';
    for(var i=0;i<metricOrder.length;i++){
      var key = metricOrder[i];
      var m = metrics[key];
      if(!m) continue;
      var c = cls(key, m.value);
      var p = pct(key, m.value);
      var v = fmt(key, m);
      if(c==='critical') worst='critical';
      else if(c==='warning'&&worst==='ok') worst='warning';
      html += '<div class="card '+c+'" data-metric="'+key+'"><div class="label">'+(metricNames[key]||key)+'</div><div class="value">'+v+'<span class="unit">'+(m.unit||'')+'</span></div><div class="spark"></div>';
      if(p>0) html += '<div class="bar '+c+'" style="width:'+Math.round(p)+'%"></div>';
      html += '</div>';
    }
    grid.innerHTML = html;
    var dot = document.querySelector('.status-dot');
    if(dot){dot.className='status-dot '+worst}
    // Re-render sparklines after DOM update.
    renderSparklines(historyData);
  }

  // -- Alert Filter/Search --
  var filterBar = document.getElementById('alert-filter-bar');
  if(filterBar){
    filterBar.addEventListener('click',function(e){
      if(e.target.classList.contains('filter-btn')){
        filterBar.querySelectorAll('.filter-btn').forEach(function(b){b.classList.remove('active')});
        e.target.classList.add('active');
        currentFilter=e.target.getAttribute('data-filter');
        renderFilteredAlerts();
      }
    });
  }
  var searchInput=document.getElementById('alert-search');
  if(searchInput){
    searchInput.addEventListener('input',function(){
      currentSearch=this.value.toLowerCase();
      renderFilteredAlerts();
    });
  }

  function renderFilteredAlerts(){
    if(allAlerts.length===0) return;
    var recent = allAlerts.slice(-20).reverse();
    var secHtml='', alertHtml='';
    var secCount=0, alertCount=0;
    for(var i=0;i<recent.length;i++){
      var a=recent[i];
      var sev=a.severity||'INFO';
      var c=sev.toLowerCase();
      var ts=a.timestamp?new Date(a.timestamp).toLocaleString('en-GB',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).replace(',',''):'';
      var row='<tr><td>'+ts+'</td><td><span class="sev '+c+'">'+sev+'</span></td><td class="hide-mobile">'+escHtml(a.metric||'')+'</td><td class="msg-cell">'+escHtml(a.message||'')+'</td></tr>';
      // Security events always go to their own section (filter/search don't hide them).
      if(sev==='SECURITY'){
        if(currentSearch&&(a.metric||'').toLowerCase().indexOf(currentSearch)===-1&&(a.message||'').toLowerCase().indexOf(currentSearch)===-1) continue;
        secHtml+=row;secCount++;
      } else {
        // Apply filter to non-security alerts only.
        if(currentFilter!=='all'&&currentFilter!=='security'&&c!==currentFilter) continue;
        if(currentFilter==='security') continue;
        if(currentSearch&&(a.metric||'').toLowerCase().indexOf(currentSearch)===-1&&(a.message||'').toLowerCase().indexOf(currentSearch)===-1) continue;
        alertHtml+=row;alertCount++;
      }
    }
    // Update security section.
    var secSection = document.getElementById('security-section');
    if(secCount>0){
      if(!secSection){
        var sections=document.querySelector('.sections');
        var alertSec=document.getElementById('alerts-section');
        var div=document.createElement('div');
        div.className='section';div.id='security-section';
        sections.insertBefore(div, alertSec);
        secSection=div;
      }
      secSection.innerHTML='<h2><span class="icon">&#x26A0;</span> Security Events <span class="count">'+secCount+'</span></h2><table><tr><th>Time</th><th>Severity</th><th class="hide-mobile">Source</th><th>Message</th></tr>'+secHtml+'</table>';
    } else if(secSection){
      secSection.remove();
    }
    // Update alerts table.
    var alertSection=document.getElementById('alerts-section');
    if(!alertSection) return;
    var tableEl=document.getElementById('alerts-table');
    if(alertCount>0){
      if(!tableEl){
        var p=alertSection.querySelector('.empty');
        if(p) p.remove();
        tableEl=document.createElement('table');tableEl.id='alerts-table';
        alertSection.appendChild(tableEl);
      }
      tableEl.innerHTML='<tr><th>Time</th><th>Severity</th><th class="hide-mobile">Metric</th><th>Message</th></tr>'+alertHtml;
    } else if(tableEl){
      tableEl.innerHTML='<tr><th>Time</th><th>Severity</th><th class="hide-mobile">Metric</th><th>Message</th></tr>';
    }
    // Update count badge in heading.
    var h2=alertSection.querySelector('h2');
    if(h2){
      var badge=h2.querySelector('.count');
      if(alertCount>0){
        if(!badge){badge=document.createElement('span');badge.className='count';h2.appendChild(badge)}
        badge.textContent=alertCount;
      }else if(badge){badge.remove()}
    }
  }

  // -- Containers --
  function renderContainers(containers){
    var grid=document.getElementById('container-grid');
    var countEl=document.getElementById('container-count');
    if(!grid) return;
    if(!containers||containers.length===0){
      grid.innerHTML='<p class="empty">No containers</p>';
      if(countEl) countEl.textContent='0';
      return;
    }
    if(countEl) countEl.textContent=containers.length;
    var html='';
    for(var i=0;i<containers.length;i++){
      var c=containers[i];
      html+='<div class="container-card"><span class="container-badge '+escHtml(c.state)+'"></span><div><div class="container-name">'+escHtml(c.name)+'</div><div class="container-status">'+escHtml(c.status)+'</div></div></div>';
    }
    grid.innerHTML=html;
  }

  // -- Interactive Chart Modal --
  var chartModal=document.getElementById('chart-modal');
  var chartSvg=document.getElementById('chart-svg');
  var chartTooltip=document.getElementById('chart-tooltip');
  var chartTitle=document.getElementById('chart-title');
  var chartRange=document.getElementById('chart-range');
  var currentChartMetric='';
  var currentChartHours=24;

  document.getElementById('metrics-grid').addEventListener('click',function(e){
    var card=e.target.closest('.card[data-metric]');
    if(!card) return;
    var key=card.getAttribute('data-metric');
    var label=metricNames[key]||key;
    currentChartMetric=key;
    chartTitle.textContent=label+' History';
    chartRange.querySelectorAll('button').forEach(function(b){b.classList.toggle('active',parseInt(b.getAttribute('data-hours'))===currentChartHours)});
    // Fetch full 24h history for chart modal.
    fetch('/api/metrics/history?limit=8640').then(function(r){return r.json()}).then(function(hist){
      fullHistoryData=hist;
      drawChart();
    }).catch(function(){drawChart()});
    chartModal.classList.add('active');
  });

  document.getElementById('chart-close').addEventListener('click',function(){chartModal.classList.remove('active')});
  chartModal.addEventListener('click',function(e){if(e.target===chartModal)chartModal.classList.remove('active')});
  document.addEventListener('keydown',function(e){if(e.key==='Escape')chartModal.classList.remove('active')});

  chartRange.addEventListener('click',function(e){
    if(e.target.tagName!=='BUTTON') return;
    currentChartHours=parseInt(e.target.getAttribute('data-hours'));
    chartRange.querySelectorAll('button').forEach(function(b){b.classList.remove('active')});
    e.target.classList.add('active');
    drawChart();
  });

  function drawChart(){
    var samples=(fullHistoryData[currentChartMetric]||historyData[currentChartMetric]);
    if(!samples||samples.length<2){chartSvg.innerHTML='<text x="300" y="150" text-anchor="middle" fill="#475569" font-size="14">No data</text>';return}
    var cutoff=Date.now()-currentChartHours*3600000;
    var pts=samples.filter(function(s){return new Date(s.t).getTime()>=cutoff});
    if(pts.length<2){chartSvg.innerHTML='<text x="300" y="150" text-anchor="middle" fill="#475569" font-size="14">Not enough data</text>';return}

    var W=600,H=300,pad={t:20,r:20,b:30,l:45};
    var cw=W-pad.l-pad.r,ch=H-pad.t-pad.b;
    var vals=pts.map(function(s){return s.v});
    var times=pts.map(function(s){return new Date(s.t).getTime()});
    var mn=Math.min.apply(null,vals),mx=Math.max.apply(null,vals);
    if(mx===mn){mx=mn+10;mn=mn>5?mn-5:0}
    var tMin=times[0],tMax=times[times.length-1];
    if(tMax===tMin) tMax=tMin+1;

    function sx(t){return pad.l+((t-tMin)/(tMax-tMin))*cw}
    function sy(v){return pad.t+ch-((v-mn)/(mx-mn))*ch}

    var svg='';
    // Y axis labels.
    for(var yi=0;yi<=4;yi++){
      var yv=mn+(mx-mn)*(yi/4);
      var yy=sy(yv);
      svg+='<line x1="'+pad.l+'" y1="'+yy+'" x2="'+(W-pad.r)+'" y2="'+yy+'" stroke="#334155" stroke-width="0.5"/>';
      svg+='<text x="'+(pad.l-6)+'" y="'+(yy+4)+'" text-anchor="end" fill="#64748b" font-size="10">'+yv.toFixed(1)+'</text>';
    }
    // X axis labels.
    var xlabels=5;
    for(var xi=0;xi<=xlabels;xi++){
      var xt=tMin+(tMax-tMin)*(xi/xlabels);
      var d=new Date(xt);
      svg+='<text x="'+sx(xt)+'" y="'+(H-5)+'" text-anchor="middle" fill="#64748b" font-size="10">'+d.getHours()+':'+('0'+d.getMinutes()).slice(-2)+'</text>';
    }
    // Threshold lines.
    var th=thresholds[currentChartMetric];
    if(th){
      if(th[0]>=mn&&th[0]<=mx){
        var yw=sy(th[0]);
        svg+='<line x1="'+pad.l+'" y1="'+yw+'" x2="'+(W-pad.r)+'" y2="'+yw+'" stroke="#fbbf24" stroke-width="1" stroke-dasharray="4,3"/>';
      }
      if(th[1]>=mn&&th[1]<=mx){
        var yc=sy(th[1]);
        svg+='<line x1="'+pad.l+'" y1="'+yc+'" x2="'+(W-pad.r)+'" y2="'+yc+'" stroke="#f87171" stroke-width="1" stroke-dasharray="4,3"/>';
      }
    }
    // Data path.
    var pathD='M';
    for(var i=0;i<pts.length;i++){
      pathD+=sx(times[i]).toFixed(1)+','+sy(vals[i]).toFixed(1)+(i<pts.length-1?' L':'');
    }
    svg+='<path d="'+pathD+'" fill="none" stroke="#3b82f6" stroke-width="1.5" stroke-linejoin="round"/>';
    // Invisible rect for hover.
    svg+='<rect id="chart-hover-area" x="'+pad.l+'" y="'+pad.t+'" width="'+cw+'" height="'+ch+'" fill="transparent"/>';
    chartSvg.innerHTML=svg;

    // Hover interaction.
    var hoverArea=document.getElementById('chart-hover-area');
    hoverArea.addEventListener('mousemove',function(ev){
      var rect=chartSvg.getBoundingClientRect();
      var mouseX=ev.clientX-rect.left;
      var scaleX=600/rect.width;
      var svgX=mouseX*scaleX;
      var t=tMin+((svgX-pad.l)/cw)*(tMax-tMin);
      // Find nearest point.
      var best=0,bestDist=Infinity;
      for(var j=0;j<times.length;j++){
        var dist=Math.abs(times[j]-t);
        if(dist<bestDist){bestDist=dist;best=j}
      }
      var dt=new Date(times[best]);
      chartTooltip.style.display='block';
      chartTooltip.style.left=(mouseX+10)+'px';
      chartTooltip.style.top=(ev.clientY-rect.top-30)+'px';
      chartTooltip.textContent=vals[best].toFixed(1)+' @ '+dt.getHours()+':'+('0'+dt.getMinutes()).slice(-2)+':'+('0'+dt.getSeconds()).slice(-2);
    });
    hoverArea.addEventListener('mouseleave',function(){chartTooltip.style.display='none'});
  }

  // -- Sparklines --
  function renderSparklines(hist){
    var cards=document.querySelectorAll('.card[data-metric]');
    for(var i=0;i<cards.length;i++){
      var key=cards[i].getAttribute('data-metric');
      var samples=hist[key];
      if(!samples||samples.length<2) continue;
      var sparkEl=cards[i].querySelector('.spark');
      if(!sparkEl) continue;
      var pts=samples.slice(-60);
      var vals=pts.map(function(s){return s.v});
      var mn=Math.min.apply(null,vals);
      var mx=Math.max.apply(null,vals);
      if(mx===mn){mx=mn+1}
      var w=100,h=32;
      var step=w/(vals.length-1);
      var d='M';
      for(var j=0;j<vals.length;j++){
        var x=(j*step).toFixed(1);
        var y=(h-((vals[j]-mn)/(mx-mn))*h).toFixed(1);
        d+=x+','+y+(j<vals.length-1?' L':'');
      }
      sparkEl.innerHTML='<svg viewBox="0 0 '+w+' '+h+'" preserveAspectRatio="none"><path d="'+d+'"/></svg>';
    }
  }

  function escHtml(s){
    var d=document.createElement('div');d.textContent=s||'';return d.innerHTML;
  }

  // Initial sparkline load.
  fetch('/api/metrics/history').then(function(r){return r.json()}).then(function(hist){
    historyData=hist;
    renderSparklines(hist);
  }).catch(function(){});
})();
</script>
</body>
</html>`))

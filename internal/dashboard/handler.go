package dashboard

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/jiin/picky/internal/alert"
	"github.com/jiin/picky/internal/collector"
	"github.com/jiin/picky/internal/config"
)

// Dashboard serves a lightweight web status page.
type Dashboard struct {
	hostname    string
	engine      *alert.Engine
	thresholds  config.ThresholdsConfig
	metricStore *collector.MetricStore
	startedAt   time.Time
}

func New(hostname string, engine *alert.Engine, thresholds config.ThresholdsConfig, store *collector.MetricStore) *Dashboard {
	return &Dashboard{
		hostname:    hostname,
		engine:      engine,
		thresholds:  thresholds,
		metricStore: store,
		startedAt:   time.Now(),
	}
}

// UpdateThresholds safely replaces thresholds at runtime.
func (d *Dashboard) UpdateThresholds(t config.ThresholdsConfig) {
	d.thresholds = t
}

// Handler returns an http.Handler with all dashboard routes.
func (d *Dashboard) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/api/metrics", d.handleAPIMetrics)
	mux.HandleFunc("/api/metrics/history", d.handleAPIMetricsHistory)
	mux.HandleFunc("/api/alerts", d.handleAPIAlerts)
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
	if d.metricStore != nil {
		json.NewEncoder(w).Encode(d.metricStore.AllHistory())
	} else {
		w.Write([]byte("{}"))
	}
}

func (d *Dashboard) handleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	history := d.engine.AlertHistory()
	if history == nil {
		history = []alert.AlertEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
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

	data := indexData{
		Hostname:      d.hostname,
		Uptime:        time.Since(d.startedAt).Round(time.Second).String(),
		OverallStatus: "ok",
		UpdatedAt:     time.Now().Format("15:04:05"),
		Thresholds:    d.thresholds,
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
	var warn, crit float64
	switch name {
	case "cpu_usage":
		warn, crit = d.thresholds.CPU.Warning, d.thresholds.CPU.Critical
	case "memory_usage":
		warn, crit = d.thresholds.Memory.Warning, d.thresholds.Memory.Critical
	case "disk_usage":
		warn, crit = d.thresholds.Disk.Warning, d.thresholds.Disk.Critical
	case "inode_usage":
		warn, crit = d.thresholds.Inode.Warning, d.thresholds.Inode.Critical
	case "swap_usage":
		warn, crit = d.thresholds.Swap.Warning, d.thresholds.Swap.Critical
	case "cpu_temp":
		warn, crit = d.thresholds.Temperature.Warning, d.thresholds.Temperature.Critical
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
.status-dot{width:12px;height:12px;border-radius:50%;display:inline-block;flex-shrink:0}
.status-dot.ok{background:#4ade80;box-shadow:0 0 8px #4ade8066}
.status-dot.warning{background:#fbbf24;box-shadow:0 0 8px #fbbf2466}
.status-dot.critical{background:#f87171;box-shadow:0 0 8px #f8717166;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
.meta{font-size:12px;color:#64748b;text-align:right}
.meta span{color:#94a3b8}
#ago{color:#94a3b8}

/* Metric Cards */
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin-bottom:24px}
.card{background:#1e293b;border-radius:8px;padding:14px 16px;position:relative;overflow:hidden;border-left:3px solid #334155;transition:border-color .3s}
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
  .meta{text-align:left}
  .grid{grid-template-columns:repeat(2,1fr);gap:8px}
  .card .value{font-size:22px}
  .section{padding:14px}
  table{font-size:12px}
  th,td{padding:6px}
  .msg-cell{max-width:180px}
  .hide-mobile{display:none}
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
  <div class="meta">
    Uptime: <span>{{.Uptime}}</span><br>
    Updated: <span id="updated-time">{{.UpdatedAt}}</span> &middot; <span id="ago">0s ago</span>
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
    {{if .Alerts}}
    <table>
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

<script>
(function(){
  var lastUpdate = Date.now();

  // "Updated X seconds ago" counter.
  setInterval(function(){
    var sec = Math.round((Date.now() - lastUpdate) / 1000);
    var el = document.getElementById('ago');
    if(el) el.textContent = sec + 's ago';
  }, 1000);

  // AJAX polling every 10 seconds.
  setInterval(function(){
    fetch('/api/metrics').then(function(r){return r.json()}).then(function(metrics){
      updateMetrics(metrics);
      lastUpdate = Date.now();
      var el = document.getElementById('updated-time');
      if(el) el.textContent = new Date().toLocaleTimeString('en-GB',{hour12:false});
    }).catch(function(){});
    fetch('/api/alerts').then(function(r){return r.json()}).then(function(alerts){
      updateAlerts(alerts);
    }).catch(function(){});
    fetch('/api/metrics/history').then(function(r){return r.json()}).then(function(hist){
      renderSparklines(hist);
    }).catch(function(){});
  }, 10000);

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
  }

  function updateAlerts(alerts){
    // alerts is sorted oldest→newest from API, we want newest first, max 20.
    var recent = alerts.slice(-20).reverse();
    var secHtml='', alertHtml='';
    var secCount=0, alertCount=0;
    for(var i=0;i<recent.length;i++){
      var a=recent[i];
      var sev=a.severity||'INFO';
      var c=sev.toLowerCase();
      if(c==='security') c='security';
      var ts=a.timestamp?new Date(a.timestamp).toLocaleString('en-GB',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).replace(',',''):'';
      var row='<tr><td>'+ts+'</td><td><span class="sev '+c+'">'+sev+'</span></td><td class="hide-mobile">'+(a.metric||'')+'</td><td class="msg-cell">'+(a.message||'')+'</td></tr>';
      if(sev==='SECURITY'){secHtml+=row;secCount++}
      else{alertHtml+=row;alertCount++}
    }
    // Update security section.
    var secSection = document.getElementById('security-section');
    if(secCount>0){
      if(!secSection){
        var sections=document.querySelector('.sections');
        var div=document.createElement('div');
        div.className='section';div.id='security-section';
        sections.insertBefore(div, sections.firstChild);
        secSection=div;
      }
      secSection.innerHTML='<h2><span class="icon">&#x26A0;</span> Security Events <span class="count">'+secCount+'</span></h2><table><tr><th>Time</th><th>Severity</th><th class="hide-mobile">Source</th><th>Message</th></tr>'+secHtml+'</table>';
    } else if(secSection){
      secSection.remove();
    }
    // Update alerts section.
    var alertSection=document.getElementById('alerts-section');
    if(alertSection){
      var countSpan=alertCount?'<span class="count">'+alertCount+'</span>':'';
      if(alertCount>0){
        alertSection.innerHTML='<h2><span class="icon">&#x1F514;</span> Recent Alerts '+countSpan+'</h2><table><tr><th>Time</th><th>Severity</th><th class="hide-mobile">Metric</th><th>Message</th></tr>'+alertHtml+'</table>';
      } else {
        alertSection.innerHTML='<h2><span class="icon">&#x1F514;</span> Recent Alerts</h2><p class="empty">No alerts</p>';
      }
    }
  }

  function renderSparklines(hist){
    var cards=document.querySelectorAll('.card[data-metric]');
    for(var i=0;i<cards.length;i++){
      var key=cards[i].getAttribute('data-metric');
      var samples=hist[key];
      if(!samples||samples.length<2) continue;
      var sparkEl=cards[i].querySelector('.spark');
      if(!sparkEl) continue;
      // Take last 60 samples (10 minutes at 10s interval).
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

  // Initial sparkline load.
  fetch('/api/metrics/history').then(function(r){return r.json()}).then(function(hist){
    renderSparklines(hist);
  }).catch(function(){});
})();
</script>
</body>
</html>`))

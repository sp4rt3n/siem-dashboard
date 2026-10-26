/* FortiSIEM Pro — Network Topology Designer (Cisco Packet Tracer–style) */

const TopologyView = (() => {
  /* ── State ──────────────────────────────────────────────── */
  let _canvas, _ctx, _W, _H;
  let _nodes  = [];
  let _edges  = [];
  let _sel    = null;   // selected node id
  let _selEdge = null;  // selected edge id
  let _mode   = 'select'; // select | add | connect | delete
  let _addType = null;    // device type queued for placement
  let _connSrc = null;    // first node for connect mode
  let _linkType = 'ethernet';
  let _pan    = { x: 0, y: 0 };
  let _scale  = 1;
  let _drag   = null;  // { node, ox, oy }
  let _panSt  = null;
  let _animFrame = 0;
  let _flowOff = 0;
  let _snapGrid = true;
  let _showLabels = true;
  let _showIPs = true;
  let _contextMenu = null; // { x, y, nodeId } | null
  let _pendingConnX = 0, _pendingConnY = 0; // rubber-band end
  let _lastMouseCanvas = { x: 0, y: 0 }; // canvas coords for rubber-band
  let _idSeq = 1;

  const SNAP = 20;

  /* ── Device catalogue ──────────────────────────────────── */
  const DEVICES = [
    { group: 'Network', items: [
      { type:'internet',  label:'Internet',       color:'#4a5568', icon:'🌐' },
      { type:'router',    label:'Router',         color:'#0ea5e9', icon:'⬡' },
      { type:'l3switch',  label:'L3 Switch',      color:'#06b6d4', icon:'◈' },
      { type:'switch',    label:'L2 Switch',      color:'#3b82f6', icon:'▦' },
      { type:'wap',       label:'Access Point',   color:'#8b5cf6', icon:'📶' },
    ]},
    { group: 'Security', items: [
      { type:'firewall',  label:'Firewall',       color:'#f97316', icon:'🛡' },
      { type:'waf',       label:'WAF',            color:'#ef4444', icon:'⛊' },
      { type:'ids',       label:'IDS/IPS',        color:'#dc2626', icon:'👁' },
      { type:'vpn',       label:'VPN Gateway',    color:'#ea580c', icon:'🔒' },
    ]},
    { group: 'Servers', items: [
      { type:'server',    label:'Server',         color:'#2563eb', icon:'🖥' },
      { type:'database',  label:'Database',       color:'#7c3aed', icon:'🗄' },
      { type:'webserver', label:'Web Server',     color:'#0284c7', icon:'🌐' },
      { type:'mailserver',label:'Mail Server',    color:'#0369a1', icon:'✉' },
    ]},
    { group: 'End Devices', items: [
      { type:'pc',        label:'PC',             color:'#16a34a', icon:'🖥' },
      { type:'laptop',    label:'Laptop',         color:'#15803d', icon:'💻' },
      { type:'phone',     label:'VoIP Phone',     color:'#0d9488', icon:'📞' },
      { type:'printer',   label:'Printer',        color:'#57534e', icon:'🖨' },
    ]},
    { group: 'Cloud & IoT', items: [
      { type:'cloud',     label:'Cloud Service',  color:'#0891b2', icon:'☁' },
      { type:'iot',       label:'IoT Device',     color:'#65a30d', icon:'📡' },
      { type:'camera',    label:'IP Camera',      color:'#ca8a04', icon:'📷' },
      { type:'threat',    label:'Threat Actor',   color:'#991b1b', icon:'☠' },
    ]},
  ];

  const LINK_TYPES = [
    { id:'ethernet', label:'Ethernet',  color:'rgba(200,200,220,0.7)', dash:[], width:2 },
    { id:'fiber',    label:'Fiber',     color:'rgba(251,146,60,0.8)',  dash:[], width:2 },
    { id:'wireless', label:'Wireless',  color:'rgba(139,92,246,0.7)',  dash:[5,4], width:1.5 },
    { id:'serial',   label:'Serial',    color:'rgba(251,191,36,0.7)',  dash:[8,4], width:2 },
    { id:'threat',   label:'Threat',    color:'rgba(239,68,68,0.8)',   dash:[6,3], width:2.5, anim:true },
    { id:'alert',    label:'Alert',     color:'rgba(251,146,60,0.8)',  dash:[4,3], width:2, anim:true },
  ];

  function devInfo(type) {
    for (const g of DEVICES) {
      const d = g.items.find(i => i.type === type);
      if (d) return d;
    }
    return { type, label:type, color:'#888', icon:'?' };
  }

  /* ── Persistence ────────────────────────────────────────── */
  const STORE_KEY = 'fortisiem_topology_v2';

  function save() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({ nodes:_nodes, edges:_edges, _idSeq }));
    } catch {}
  }

  function load() {
    try {
      const d = JSON.parse(localStorage.getItem(STORE_KEY) || 'null');
      if (d && Array.isArray(d.nodes)) {
        _nodes = d.nodes; _edges = d.edges || [];
        _idSeq = d._idSeq || (_nodes.length + 1);
        return true;
      }
    } catch {}
    return false;
  }

  function clearAll() {
    if (!confirm('Clear the entire topology? This cannot be undone.')) return;
    _nodes = []; _edges = [];
    _sel = null; _selEdge = null;
    save(); _refreshProps();
  }

  /* ── Default topology ───────────────────────────────────── */
  function loadDefault() {
    const cx = 600, cy = 340;
    _nodes = [
      { id:'n1',  type:'internet',  label:'Internet',        ip:'',          x:cx,     y:60,  incidents:0 },
      { id:'n2',  type:'firewall',  label:'FW-01 (Edge)',    ip:'10.0.0.1',  x:cx,     y:180, incidents:0 },
      { id:'n3',  type:'firewall',  label:'FW-02 (Int)',     ip:'192.168.1.1',x:cx-220,y:300, incidents:0 },
      { id:'n4',  type:'switch',    label:'DMZ-SW-01',       ip:'192.168.2.1',x:cx+220,y:300, incidents:0 },
      { id:'n5',  type:'waf',       label:'WAF-01',          ip:'10.0.1.10', x:cx+100, y:220, incidents:0 },
      { id:'n6',  type:'webserver', label:'WEB-SRV-01',      ip:'192.168.2.10',x:cx+360,y:400,incidents:1 },
      { id:'n7',  type:'webserver', label:'WEB-SRV-02',      ip:'192.168.2.11',x:cx+200,y:420,incidents:0 },
      { id:'n8',  type:'l3switch',  label:'Core-SW-01',      ip:'192.168.10.1',x:cx-220,y:420,incidents:0 },
      { id:'n9',  type:'server',    label:'DC-01',           ip:'192.168.10.10',x:cx-420,y:540,incidents:0 },
      { id:'n10', type:'database',  label:'DB-SRV-01',       ip:'192.168.10.20',x:cx-240,y:540,incidents:1 },
      { id:'n11', type:'server',    label:'APP-SRV-01',      ip:'192.168.10.30',x:cx-60, y:540,incidents:0 },
      { id:'n12', type:'vpn',       label:'VPN-GW-01',       ip:'10.0.2.1',  x:cx-420, y:300, incidents:0 },
      { id:'n13', type:'pc',        label:'WIN-PC-101',      ip:'192.168.20.101',x:cx-500,y:640,incidents:0 },
      { id:'n14', type:'pc',        label:'WIN-PC-102',      ip:'192.168.20.102',x:cx-380,y:640,incidents:0 },
      { id:'n15', type:'laptop',    label:'MAC-LT-301',      ip:'192.168.20.201',x:cx-260,y:640,incidents:0 },
      { id:'n16', type:'threat',    label:'Attacker (CN)',   ip:'203.0.113.5',x:cx+460,y:60,  incidents:0, alert:true },
    ];
    _edges = [
      { id:'e1',  from:'n1',  to:'n2',  type:'ethernet', label:'' },
      { id:'e2',  from:'n2',  to:'n3',  type:'fiber',    label:'10G' },
      { id:'e3',  from:'n2',  to:'n5',  type:'ethernet', label:'' },
      { id:'e4',  from:'n5',  to:'n4',  type:'ethernet', label:'' },
      { id:'e5',  from:'n3',  to:'n12', type:'ethernet', label:'' },
      { id:'e6',  from:'n3',  to:'n8',  type:'fiber',    label:'10G' },
      { id:'e7',  from:'n4',  to:'n6',  type:'ethernet', label:'' },
      { id:'e8',  from:'n4',  to:'n7',  type:'ethernet', label:'' },
      { id:'e9',  from:'n8',  to:'n9',  type:'ethernet', label:'' },
      { id:'e10', from:'n8',  to:'n10', type:'ethernet', label:'' },
      { id:'e11', from:'n8',  to:'n11', type:'ethernet', label:'' },
      { id:'e12', from:'n8',  to:'n13', type:'ethernet', label:'' },
      { id:'e13', from:'n8',  to:'n14', type:'ethernet', label:'' },
      { id:'e14', from:'n8',  to:'n15', type:'wireless', label:'' },
      { id:'e15', from:'n16', to:'n2',  type:'threat',   label:'Attack' },
      { id:'e16', from:'n16', to:'n6',  type:'threat',   label:'SQLi' },
    ];
    _idSeq = 20;
    save();
  }

  /* ── Canvas coord utils ─────────────────────────────────── */
  function toWorld(cx, cy) {
    return { x: (cx - _pan.x) / _scale, y: (cy - _pan.y) / _scale };
  }
  function toCanvas(wx, wy) {
    return { x: wx * _scale + _pan.x, y: wy * _scale + _pan.y };
  }
  function snap(v) { return _snapGrid ? Math.round(v / SNAP) * SNAP : v; }

  /* ── Node radius ────────────────────────────────────────── */
  function nodeR(n) {
    if (n.type === 'internet' || n.type === 'cloud') return 30;
    if (n.type === 'firewall' || n.type === 'waf' || n.type === 'ids' || n.type === 'vpn') return 24;
    if (n.type === 'l3switch' || n.type === 'switch') return 26;
    if (n.type === 'pc' || n.type === 'laptop' || n.type === 'phone' || n.type === 'printer' || n.type === 'camera' || n.type === 'iot') return 20;
    if (n.type === 'threat') return 22;
    return 22;
  }

  /* ── Hit test ───────────────────────────────────────────── */
  function nodeAt(cx, cy) {
    const w = toWorld(cx, cy);
    return _nodes.find(n => Math.hypot(n.x - w.x, n.y - w.y) < nodeR(n) + 4) || null;
  }
  function edgeAt(cx, cy) {
    const w = toWorld(cx, cy);
    for (const e of _edges) {
      const a = _nodes.find(n=>n.id===e.from);
      const b = _nodes.find(n=>n.id===e.to);
      if (!a || !b) continue;
      // Point–line distance
      const dx = b.x-a.x, dy = b.y-a.y;
      const len = Math.hypot(dx,dy);
      if (len < 1) continue;
      const t = Math.max(0,Math.min(1,((w.x-a.x)*dx+(w.y-a.y)*dy)/(len*len)));
      const dist = Math.hypot(w.x-(a.x+t*dx), w.y-(a.y+t*dy));
      if (dist < 8 / _scale) return e;
    }
    return null;
  }

  /* ── Drawing ────────────────────────────────────────────── */
  function draw() {
    if (!_ctx || !_canvas) return;
    const ctx = _ctx;
    _W = _canvas.width; _H = _canvas.height;
    ctx.clearRect(0, 0, _W, _H);

    // Grid
    ctx.strokeStyle = 'rgba(255,255,255,0.04)';
    ctx.lineWidth = 1;
    const gs = SNAP * _scale;
    const ox = ((_pan.x % gs) + gs) % gs;
    const oy = ((_pan.y % gs) + gs) % gs;
    for (let x = ox - gs; x < _W + gs; x += gs) { ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,_H); ctx.stroke(); }
    for (let y = oy - gs; y < _H + gs; y += gs) { ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(_W,y); ctx.stroke(); }

    ctx.save();
    ctx.translate(_pan.x, _pan.y);
    ctx.scale(_scale, _scale);

    // Edges
    _edges.forEach(e => _drawEdge(ctx, e));

    // Rubber-band line for connect mode
    if (_mode === 'connect' && _connSrc) {
      const s = _nodes.find(n=>n.id===_connSrc);
      if (s) {
        const lt = LINK_TYPES.find(l=>l.id===_linkType) || LINK_TYPES[0];
        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(_lastMouseCanvas.x, _lastMouseCanvas.y);
        ctx.strokeStyle = lt.color;
        ctx.lineWidth = 1.5;
        ctx.setLineDash([5,4]);
        ctx.globalAlpha = 0.7;
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
      }
    }

    // Nodes
    _nodes.forEach(n => _drawNode(ctx, n));

    ctx.restore();

    // Context menu (drawn in screen space)
    if (_contextMenu) _drawContextMenu(ctx);
  }

  function _drawEdge(ctx, e) {
    const a = _nodes.find(n=>n.id===e.from);
    const b = _nodes.find(n=>n.id===e.to);
    if (!a || !b) return;

    const lt = LINK_TYPES.find(l=>l.id===e.type) || LINK_TYPES[0];
    const isSel = e.id === _selEdge;

    const ra = nodeR(a), rb = nodeR(b);
    const dx = b.x-a.x, dy = b.y-a.y, len = Math.hypot(dx,dy);
    if (len < 1) return;
    const ux = dx/len, uy = dy/len;
    const x1 = a.x + ux*ra, y1 = a.y + uy*ra;
    const x2 = b.x - ux*rb, y2 = b.y - uy*rb;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.strokeStyle = isSel ? '#fff' : lt.color;
    ctx.lineWidth = (lt.width || 2) + (isSel ? 1 : 0);
    if (lt.anim) {
      ctx.setLineDash(lt.dash.length ? lt.dash : [6,3]);
      ctx.lineDashOffset = -_flowOff * 2;
    } else {
      ctx.setLineDash(lt.dash || []);
    }
    ctx.globalAlpha = isSel ? 1 : 0.85;
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = 1;

    // Animated packet
    if (lt.anim) {
      const t = (_flowOff % 30) / 30;
      const px = x1 + (x2-x1)*t, py = y1 + (y2-y1)*t;
      ctx.beginPath(); ctx.arc(px, py, 4, 0, Math.PI*2);
      ctx.fillStyle = lt.color.replace('0.8','1').replace('0.7','1');
      ctx.fill();
    }

    // Edge label
    if (_showLabels && e.label) {
      const mx = (x1+x2)/2, my = (y1+y2)/2;
      ctx.fillStyle = lt.color;
      ctx.font = `bold ${10 / Math.max(_scale,0.6)}px Inter,sans-serif`;
      ctx.textAlign = 'center';
      const lw = ctx.measureText(e.label).width + 6;
      ctx.fillStyle = 'rgba(13,17,23,0.85)';
      ctx.fillRect(mx - lw/2, my - 7, lw, 13);
      ctx.fillStyle = lt.color;
      ctx.fillText(e.label, mx, my + 4);
    }

    // Arrow head at destination
    const ax = x2 - ux*10, ay = y2 - uy*10;
    ctx.beginPath();
    ctx.moveTo(x2, y2);
    ctx.lineTo(ax - uy*4, ay + ux*4);
    ctx.lineTo(ax + uy*4, ay - ux*4);
    ctx.closePath();
    ctx.fillStyle = lt.color;
    ctx.globalAlpha = 0.7;
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.restore();
  }

  function _drawNode(ctx, n) {
    const r = nodeR(n);
    const info = devInfo(n.type);
    const isSel = n.id === _sel;
    const isConnSrc = n.id === _connSrc;

    ctx.save();

    // Selection halo
    if (isSel || isConnSrc) {
      ctx.beginPath(); ctx.arc(n.x, n.y, r+6, 0, Math.PI*2);
      ctx.strokeStyle = isConnSrc ? '#22d3ee' : '#f97316';
      ctx.lineWidth = 2; ctx.setLineDash([4,3]); ctx.stroke();
      ctx.setLineDash([]);
    }

    // Alert pulse ring
    if (n.alert || n.incidents > 0) {
      const pr = r + 10 + Math.sin(Date.now()/400)*5;
      ctx.beginPath(); ctx.arc(n.x, n.y, pr, 0, Math.PI*2);
      ctx.fillStyle = 'rgba(239,68,68,0.12)'; ctx.fill();
    }

    // Node body
    _drawNodeShape(ctx, n, r, info);

    // Label
    if (_showLabels) {
      const fontSize = Math.max(9, Math.min(12, 11 / _scale));
      ctx.font = `500 ${fontSize}px Inter,sans-serif`;
      ctx.textAlign = 'center';
      const labelY = n.y + r + 14;

      // Label background
      const tw = ctx.measureText(n.label).width + 8;
      ctx.fillStyle = 'rgba(13,17,23,0.75)';
      ctx.beginPath();
      ctx.roundRect(n.x - tw/2, labelY - 11, tw, 14, 3);
      ctx.fill();
      ctx.fillStyle = '#e2eaf5';
      ctx.fillText(n.label, n.x, labelY);

      // IP label
      if (_showIPs && n.ip) {
        const ipFontSize = Math.max(8, Math.min(10, 9 / _scale));
        ctx.font = `${ipFontSize}px JetBrains Mono,monospace`;
        const ipW = ctx.measureText(n.ip).width + 6;
        const ipY = labelY + 13;
        ctx.fillStyle = 'rgba(13,17,23,0.65)';
        ctx.beginPath();
        ctx.roundRect(n.x - ipW/2, ipY - 9, ipW, 12, 2);
        ctx.fill();
        ctx.fillStyle = 'rgba(139,148,158,0.9)';
        ctx.fillText(n.ip, n.x, ipY);
      }
    }

    // Incident badge
    if (n.incidents > 0) {
      ctx.beginPath(); ctx.arc(n.x + r*0.72, n.y - r*0.72, 8, 0, Math.PI*2);
      ctx.fillStyle = '#ef4444'; ctx.fill();
      ctx.fillStyle = '#fff';
      ctx.font = `bold ${Math.min(8,8)}px Inter,sans-serif`;
      ctx.textAlign = 'center';
      ctx.fillText(n.incidents > 9 ? '9+' : n.incidents, n.x + r*0.72, n.y - r*0.72 + 3);
    }

    ctx.restore();
  }

  function _drawNodeShape(ctx, n, r, info) {
    const x = n.x, y = n.y;

    // Shape gradient
    const g = ctx.createRadialGradient(x - r*0.35, y - r*0.35, 1, x, y, r);
    const c = info.color;
    g.addColorStop(0, c + 'ee');
    g.addColorStop(1, c + '88');

    ctx.beginPath();

    if (n.type === 'internet' || n.type === 'cloud') {
      // Cloud shape
      ctx.arc(x, y, r, 0, Math.PI*2);
    } else if (n.type === 'firewall' || n.type === 'waf') {
      // Shield
      const h = r * 1.1;
      ctx.moveTo(x, y - h);
      ctx.lineTo(x + r*0.9, y - h*0.4);
      ctx.lineTo(x + r*0.9, y + h*0.15);
      ctx.quadraticCurveTo(x + r*0.6, y + h*0.7, x, y + h);
      ctx.quadraticCurveTo(x - r*0.6, y + h*0.7, x - r*0.9, y + h*0.15);
      ctx.lineTo(x - r*0.9, y - h*0.4);
      ctx.closePath();
    } else if (n.type === 'switch' || n.type === 'l3switch') {
      // Rectangle with rounded corners
      const hw = r*1.4, hh = r*0.7;
      ctx.roundRect(x-hw, y-hh, hw*2, hh*2, 6);
    } else if (n.type === 'router') {
      // Circle with notches
      ctx.arc(x, y, r, 0, Math.PI*2);
    } else if (n.type === 'database') {
      // Cylinder shape (ellipse top + rect body)
      ctx.ellipse(x, y - r*0.5, r, r*0.3, 0, 0, Math.PI*2);
    } else if (n.type === 'pc' || n.type === 'laptop') {
      // Monitor shape
      const hw = r*1.15, hh = r*0.85;
      ctx.roundRect(x-hw, y-hh, hw*2, hh*2, 5);
    } else if (n.type === 'threat') {
      // Octagon
      for (let i = 0; i < 8; i++) {
        const a = (i * Math.PI / 4) - Math.PI/8;
        i === 0 ? ctx.moveTo(x + r*Math.cos(a), y + r*Math.sin(a))
                : ctx.lineTo(x + r*Math.cos(a), y + r*Math.sin(a));
      }
      ctx.closePath();
    } else {
      ctx.arc(x, y, r, 0, Math.PI*2);
    }

    ctx.fillStyle = g;
    ctx.fill();
    ctx.strokeStyle = n.alert ? '#ef4444' : info.color + 'cc';
    ctx.lineWidth = n.alert ? 2.5 : 1.5;
    ctx.stroke();

    // Device icon text
    if (info.icon && info.icon.length <= 2) {
      const fontSize = Math.round(r * 0.95);
      ctx.font = `${fontSize}px serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = 'rgba(255,255,255,0.9)';
      ctx.fillText(info.icon, x, y + 1);
      ctx.textBaseline = 'alphabetic';
    }

    // Switch port lines
    if (n.type === 'switch' || n.type === 'l3switch') {
      const hw = r*1.4, hh = r*0.7;
      const ports = 6;
      ctx.strokeStyle = 'rgba(255,255,255,0.4)';
      ctx.lineWidth = 1;
      for (let i = 0; i < ports; i++) {
        const px = x - hw + (hw*2/(ports+1)) * (i+1);
        ctx.beginPath();
        ctx.rect(px-3, y-hh+4, 6, 8);
        ctx.stroke();
      }
    }

    // Router ring
    if (n.type === 'router') {
      ctx.beginPath(); ctx.arc(x, y, r-6, 0, Math.PI*2);
      ctx.strokeStyle = 'rgba(255,255,255,0.25)';
      ctx.lineWidth = 1;
      ctx.stroke();
      // Cross arrows
      const al = r - 4;
      [[0,-1],[0,1],[-1,0],[1,0]].forEach(([dx,dy]) => {
        ctx.beginPath();
        ctx.moveTo(x+dx*4, y+dy*4);
        ctx.lineTo(x+dx*al, y+dy*al);
        ctx.strokeStyle = 'rgba(255,255,255,0.5)';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      });
    }

    // Database cylinder body
    if (n.type === 'database') {
      ctx.beginPath();
      ctx.rect(x-r, y-r*0.5, r*2, r*0.9);
      ctx.fillStyle = info.color + '88';
      ctx.fill();
      ctx.strokeStyle = info.color + 'cc';
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(x, y+r*0.4, r, r*0.3, 0, 0, Math.PI*2);
      ctx.fillStyle = info.color + 'bb';
      ctx.fill();
      ctx.stroke();
    }
  }

  function _drawContextMenu(ctx) {
    // Rendered as overlay DOM — nothing to draw on canvas
  }

  /* ── Render template ────────────────────────────────────── */
  function render() {
    const tabGroups = DEVICES.map(g => `
      <div class="topo-dev-group">
        <div class="topo-dev-group-label">${g.group}</div>
        ${g.items.map(d => `
          <div class="topo-dev-item" title="Drag to canvas or click to place: ${d.label}" data-type="${d.type}"
               draggable="true"
               ondragstart="TopologyView._paletteDragStart(event,'${d.type}')"
               onclick="TopologyView._paletteClick('${d.type}')">
            <span class="topo-dev-icon" style="color:${d.color}">${d.icon}</span>
            <span class="topo-dev-name">${d.label}</span>
          </div>`).join('')}
      </div>`).join('');

    const linkOpts = LINK_TYPES.map(l =>
      `<option value="${l.id}">${l.label}</option>`).join('');

    return `
<div class="topo-root">
  <!-- Toolbar -->
  <div class="topo-toolbar">
    <div class="topo-toolbar-group">
      <button class="topo-tool active" id="tool-select"  onclick="TopologyView.setMode('select')"  title="Select / Move (V)">&#9654; Select</button>
      <button class="topo-tool"        id="tool-connect" onclick="TopologyView.setMode('connect')" title="Draw Link (C)">⟵⟶ Connect</button>
      <button class="topo-tool"        id="tool-delete"  onclick="TopologyView.setMode('delete')"  title="Delete (Del)">&#128465; Delete</button>
    </div>
    <div class="topo-toolbar-sep"></div>
    <div class="topo-toolbar-group topo-toolbar-link">
      <label class="topo-lbl">Link:</label>
      <select class="topo-select" id="topoLinkSel" onchange="TopologyView.setLinkType(this.value)">${linkOpts}</select>
    </div>
    <div class="topo-toolbar-sep"></div>
    <div class="topo-toolbar-group">
      <button class="topo-tool" onclick="TopologyView.zoomIn()"  title="Zoom In (+)">+</button>
      <button class="topo-tool" onclick="TopologyView.zoomOut()" title="Zoom Out (-)">−</button>
      <button class="topo-tool" onclick="TopologyView.fitView()" title="Fit All (F)">&#8859; Fit</button>
    </div>
    <div class="topo-toolbar-sep"></div>
    <div class="topo-toolbar-group">
      <label class="topo-lbl" style="gap:4px">
        <input type="checkbox" id="snapChk" ${_snapGrid?'checked':''} onchange="TopologyView.toggleSnap(this.checked)" style="accent-color:var(--accent)">
        Grid Snap
      </label>
      <label class="topo-lbl" style="gap:4px">
        <input type="checkbox" id="labelChk" ${_showLabels?'checked':''} onchange="TopologyView.toggleLabels(this.checked)" style="accent-color:var(--accent)">
        Labels
      </label>
      <label class="topo-lbl" style="gap:4px">
        <input type="checkbox" id="ipChk" ${_showIPs?'checked':''} onchange="TopologyView.toggleIPs(this.checked)" style="accent-color:var(--accent)">
        Show IP
      </label>
    </div>
    <div class="topo-toolbar-sep"></div>
    <div class="topo-toolbar-group">
      <button class="topo-tool" onclick="TopologyView._exportPNG()" title="Export as PNG">&#8659; PNG</button>
      <button class="topo-tool" onclick="TopologyView._loadDefaultTopo()" title="Load default example topology">&#8635; Reset</button>
      <button class="topo-tool topo-tool-danger" onclick="TopologyView._clearAll()" title="Clear all">&#128465; Clear</button>
    </div>
    <div style="flex:1"></div>
    <div class="topo-hint" id="topoHint">Click to select. Drag to move. Scroll to zoom.</div>
  </div>

  <!-- Body (sidebar + canvas + props) -->
  <div class="topo-body">

    <!-- Device Palette -->
    <div class="topo-sidebar">
      <div class="topo-sidebar-title">Device Palette</div>
      <div class="topo-sidebar-sub">Drag to canvas or click to place</div>
      ${tabGroups}
    </div>

    <!-- Canvas -->
    <div class="topo-canvas-wrap" id="topoWrap" style="position:relative;flex:1;overflow:hidden;background:var(--bg-base,#0d1117)"
         ondragover="TopologyView._canvasDragOver(event)"
         ondragleave="document.getElementById('topoWrap').classList.remove('drag-over')"
         ondrop="TopologyView._canvasDrop(event)">
      <canvas id="topoCanvas" style="width:100%;height:100%;display:block"></canvas>
      <!-- Context menu -->
      <div id="topoCtxMenu" class="topo-ctx-menu" style="display:none"></div>
      <!-- Zoom level badge -->
      <div style="position:absolute;left:12px;bottom:12px;display:flex;flex-direction:column;gap:4px">
        <button class="topo-zoom-btn" onclick="TopologyView.zoomIn()">+</button>
        <button class="topo-zoom-btn" onclick="TopologyView.zoomOut()">−</button>
        <button class="topo-zoom-btn" onclick="TopologyView.fitView()" title="Fit">&#8859;</button>
      </div>
      <div id="topoZoomLabel" style="position:absolute;left:48px;bottom:14px;font-size:11px;color:var(--text-muted,#8b949e);">100%</div>
      <!-- Mode hint -->
      <div id="topoModeLabel" style="position:absolute;left:50%;top:12px;transform:translateX(-50%);
        font-size:11px;font-weight:600;padding:4px 12px;border-radius:6px;display:none;
        background:rgba(249,115,22,0.15);border:1px solid rgba(249,115,22,0.4);color:#f97316;pointer-events:none;"></div>
    </div>

    <!-- Properties Panel -->
    <div class="topo-props" id="topoProps">
      <div class="topo-props-title">Properties</div>
      <div id="topoPropContent">
        <div style="color:var(--text-muted,#8b949e);font-size:12px;text-align:center;padding:24px 0">
          Select a device or link to view and edit its properties.
        </div>
      </div>
    </div>

  </div>
</div>

<style>
/* ── Topology Designer CSS ────────────────────────────────── */
.topo-root { display:flex; flex-direction:column; height:100%; overflow:hidden;
  font-family:Inter,system-ui,sans-serif; }

.topo-toolbar { display:flex; align-items:center; flex-wrap:wrap; gap:6px;
  padding:8px 12px; background:var(--bg-surface,#161b22);
  border-bottom:1px solid var(--border,#30363d); flex-shrink:0; min-height:46px; }
.topo-toolbar-group { display:flex; align-items:center; gap:4px; flex-wrap:wrap; }
.topo-toolbar-sep { width:1px; height:22px; background:var(--border,#30363d); margin:0 2px; }
.topo-toolbar-link { gap:6px; }
.topo-tool { padding:5px 10px; border:1px solid var(--border,#30363d);
  background:var(--bg-elevated,#1c2330); border-radius:6px;
  color:var(--fg,#e6edf3); font-size:11px; cursor:pointer; white-space:nowrap;
  transition:background .12s, border-color .12s; }
.topo-tool:hover { background:rgba(255,255,255,0.07); border-color:#555; }
.topo-tool.active { background:rgba(249,115,22,0.15); border-color:rgba(249,115,22,0.5);
  color:#f97316; font-weight:600; }
.topo-tool-danger:hover { background:rgba(239,68,68,0.15); border-color:rgba(239,68,68,0.4); color:#ef4444; }
.topo-lbl { display:flex; align-items:center; font-size:11px; color:var(--text-muted,#8b949e); gap:4px; cursor:pointer; }
.topo-select { padding:4px 8px; border:1px solid var(--border,#30363d);
  background:var(--bg-elevated,#1c2330); border-radius:6px; color:var(--fg,#e6edf3); font-size:11px; cursor:pointer; }
.topo-hint { font-size:10px; color:var(--text-muted,#8b949e); white-space:nowrap; }

.topo-body { display:flex; flex:1; overflow:hidden; }

/* Sidebar */
.topo-sidebar { width:148px; flex-shrink:0; overflow-y:auto; overflow-x:hidden;
  background:var(--bg-surface,#161b22); border-right:1px solid var(--border,#30363d);
  padding-bottom:12px; scrollbar-width:thin; }
.topo-sidebar::-webkit-scrollbar { width:4px; }
.topo-sidebar::-webkit-scrollbar-thumb { background:var(--border,#30363d); border-radius:2px; }
.topo-sidebar-title { font-size:11px; font-weight:700; letter-spacing:.08em; text-transform:uppercase;
  color:var(--fg,#e6edf3); padding:12px 12px 2px; }
.topo-sidebar-sub { font-size:10px; color:var(--text-muted,#8b949e); padding:0 12px 8px; }
.topo-dev-group { margin-bottom:4px; }
.topo-dev-group-label { font-size:9px; font-weight:700; letter-spacing:.1em; text-transform:uppercase;
  color:var(--text-muted,#8b949e); padding:8px 12px 4px; }
.topo-dev-item { display:flex; align-items:center; gap:7px; padding:6px 12px;
  cursor:pointer; border-radius:0; transition:background .1s; }
.topo-dev-item:hover { background:rgba(249,115,22,0.1); }
.topo-dev-item.placing { background:rgba(249,115,22,0.2); }
.topo-dev-icon { font-size:14px; width:18px; text-align:center; flex-shrink:0; }
.topo-dev-name { font-size:11px; color:var(--fg,#e6edf3); }

/* Canvas zone */
.topo-canvas-wrap { cursor:grab; }
.topo-canvas-wrap.mode-add    { cursor:crosshair; }
.topo-canvas-wrap.mode-connect { cursor:cell; }
.topo-canvas-wrap.mode-delete { cursor:not-allowed; }
.topo-zoom-btn { width:28px; height:28px; border:1px solid var(--border,#30363d);
  background:var(--bg-surface,#161b22); border-radius:6px; color:var(--fg,#e6edf3);
  font-size:14px; cursor:pointer; display:flex; align-items:center; justify-content:center;
  transition:background .12s; }
.topo-zoom-btn:hover { background:rgba(255,255,255,0.08); }

/* Context menu */
.topo-ctx-menu { position:absolute; background:var(--bg-surface,#161b22);
  border:1px solid var(--border,#30363d); border-radius:8px;
  box-shadow:0 8px 24px rgba(0,0,0,.5); min-width:160px; z-index:100; overflow:hidden; }
.topo-ctx-item { padding:8px 14px; font-size:12px; color:var(--fg,#e6edf3);
  cursor:pointer; display:flex; align-items:center; gap:8px; }
.topo-ctx-item:hover { background:rgba(255,255,255,0.07); }
.topo-ctx-item.danger { color:#ef4444; }
.topo-ctx-item.danger:hover { background:rgba(239,68,68,0.1); }
.topo-ctx-sep { height:1px; background:var(--border,#30363d); margin:3px 0; }

/* Properties panel */
.topo-props { width:220px; flex-shrink:0; overflow-y:auto; overflow-x:hidden;
  background:var(--bg-surface,#161b22); border-left:1px solid var(--border,#30363d);
  padding:0 0 12px; scrollbar-width:thin; }
.topo-props::-webkit-scrollbar { width:4px; }
.topo-props::-webkit-scrollbar-thumb { background:var(--border,#30363d); border-radius:2px; }
.topo-props-title { font-size:11px; font-weight:700; letter-spacing:.08em; text-transform:uppercase;
  color:var(--fg,#e6edf3); padding:12px 14px 8px;
  border-bottom:1px solid var(--border,#30363d); position:sticky; top:0;
  background:var(--bg-surface,#161b22); z-index:1; }
.topo-prop-row { display:flex; flex-direction:column; padding:8px 14px; gap:4px;
  border-bottom:1px solid rgba(255,255,255,0.04); }
.topo-prop-label { font-size:10px; color:var(--text-muted,#8b949e); text-transform:uppercase;
  letter-spacing:.06em; font-weight:600; }
.topo-prop-input { background:var(--bg-base,#0d1117); border:1px solid var(--border,#30363d);
  border-radius:5px; color:var(--fg,#e6edf3); font-size:12px; padding:5px 8px;
  width:100%; box-sizing:border-box; font-family:inherit; outline:none; }
.topo-prop-input:focus { border-color:rgba(249,115,22,0.5); }
.topo-prop-select { background:var(--bg-base,#0d1117); border:1px solid var(--border,#30363d);
  border-radius:5px; color:var(--fg,#e6edf3); font-size:12px; padding:5px 8px;
  width:100%; box-sizing:border-box; outline:none; cursor:pointer; }
.topo-icon-badge { display:inline-flex; align-items:center; justify-content:center;
  width:36px; height:36px; border-radius:50%; font-size:18px; }
.topo-prop-actions { display:flex; flex-direction:column; gap:6px; padding:10px 14px; }
.topo-btn-full { width:100%; padding:7px 10px; border-radius:6px; font-size:12px;
  cursor:pointer; border:1px solid var(--border,#30363d); text-align:center;
  background:var(--bg-elevated,#1c2330); color:var(--fg,#e6edf3); transition:background .12s; }
.topo-btn-full:hover { background:rgba(255,255,255,0.08); }
.topo-btn-danger { border-color:rgba(239,68,68,0.4); color:#ef4444; }
.topo-btn-danger:hover { background:rgba(239,68,68,0.12); }
.topo-btn-primary { border-color:rgba(249,115,22,0.4); color:#f97316; }
.topo-btn-primary:hover { background:rgba(249,115,22,0.12); }

/* Legend strip */
.topo-legend { display:flex; flex-wrap:wrap; gap:12px; padding:6px 12px;
  background:var(--bg-surface,#161b22); border-top:1px solid var(--border,#30363d);
  font-size:10px; color:var(--text-muted,#8b949e); flex-shrink:0; }
.topo-legend-item { display:flex; align-items:center; gap:5px; }
.topo-legend-dot { width:10px; height:10px; border-radius:50%; flex-shrink:0; }
.topo-legend-line { width:24px; height:2px; flex-shrink:0; border-radius:1px; }

/* Drag-and-drop */
.topo-dev-item[draggable="true"] { cursor:grab; }
.topo-dev-item[draggable="true"]:active { cursor:grabbing; }
.topo-canvas-wrap.drag-over { outline:2px dashed rgba(249,115,22,0.6); outline-offset:-2px; }
</style>`;
  }

  /* ── Mount / Unmount ─────────────────────────────────────── */
  function mount() {
    if (!load()) loadDefault();

    const tryInit = (tries) => {
      const c = document.getElementById('topoCanvas');
      if (!c) return;
      const p = c.parentElement;
      if ((p.offsetWidth < 50 || p.offsetHeight < 50) && tries > 0) {
        setTimeout(() => tryInit(tries-1), 80); return;
      }
      _canvas = c;
      _ctx = c.getContext('2d');
      _resize();

      if (window._topoObs) window._topoObs.disconnect();
      window._topoObs = new ResizeObserver(_resize);
      window._topoObs.observe(p);

      c.addEventListener('mousedown',   _onMouseDown);
      c.addEventListener('mousemove',   _onMouseMove);
      c.addEventListener('mouseup',     _onMouseUp);
      c.addEventListener('wheel',       _onWheel, { passive:false });
      c.addEventListener('dblclick',    _onDblClick);
      c.addEventListener('contextmenu', _onCtxMenu);
      c.addEventListener('mouseleave',  _onMouseLeave);
      document.addEventListener('keydown', _onKey);
      document.addEventListener('click',   _dismissCtx);

      fitView();
      _startAnim();
    };
    setTimeout(() => tryInit(10), 50);
  }

  function unmount() {
    cancelAnimationFrame(_animFrame);
    if (window._topoObs) { window._topoObs.disconnect(); window._topoObs = null; }
    if (_canvas) {
      _canvas.removeEventListener('mousedown',   _onMouseDown);
      _canvas.removeEventListener('mousemove',   _onMouseMove);
      _canvas.removeEventListener('mouseup',     _onMouseUp);
      _canvas.removeEventListener('wheel',       _onWheel);
      _canvas.removeEventListener('dblclick',    _onDblClick);
      _canvas.removeEventListener('contextmenu', _onCtxMenu);
      _canvas.removeEventListener('mouseleave',  _onMouseLeave);
    }
    document.removeEventListener('keydown', _onKey);
    document.removeEventListener('click',   _dismissCtx);
    _canvas = null; _ctx = null;
  }

  function _resize() {
    if (!_canvas) return;
    const p = _canvas.parentElement;
    const r = p.getBoundingClientRect();
    if (r.width > 50 && r.height > 50) {
      _canvas.width  = r.width;
      _canvas.height = r.height;
    }
  }

  function _startAnim() {
    const loop = () => {
      _flowOff = (_flowOff + 0.4) % 30;
      draw();
      _animFrame = requestAnimationFrame(loop);
    };
    _animFrame = requestAnimationFrame(loop);
  }

  /* ── Mouse events ────────────────────────────────────────── */
  let _mouseDownPos = null;
  let _moved = false;

  function _onMouseDown(e) {
    if (e.button !== 0) return;
    _hideCtxMenu();
    _mouseDownPos = { x: e.offsetX, y: e.offsetY };
    _moved = false;

    const node = nodeAt(e.offsetX, e.offsetY);

    if (_mode === 'delete') {
      if (node) { _deleteNode(node.id); return; }
      const edge = edgeAt(e.offsetX, e.offsetY);
      if (edge) { _deleteEdge(edge.id); return; }
      return;
    }

    if (_mode === 'add' && _addType) {
      const w = toWorld(e.offsetX, e.offsetY);
      _placeNode(_addType, snap(w.x), snap(w.y));
      return;
    }

    if (_mode === 'connect') {
      if (node) {
        if (!_connSrc) {
          _connSrc = node.id;
          _setHint('Now click the destination device to connect.');
          _updateModeBadge();
        } else if (node.id !== _connSrc) {
          _addEdge(_connSrc, node.id, _linkType);
          _connSrc = null;
          _setHint('Connected! Click another device to start a new link, or switch to Select mode.');
          _updateModeBadge();
        }
      } else {
        _connSrc = null;
        _updateModeBadge();
      }
      return;
    }

    // Select mode
    if (node) {
      _sel = node.id; _selEdge = null;
      _drag = { node, ox: e.offsetX - node.x * _scale - _pan.x, oy: e.offsetY - node.y * _scale - _pan.y };
      _canvas.style.cursor = 'grabbing';
      _refreshProps();
    } else {
      const edge = edgeAt(e.offsetX, e.offsetY);
      if (edge) {
        _sel = null; _selEdge = edge.id;
        _drag = null;
        _refreshProps();
      } else {
        _sel = null; _selEdge = null;
        _drag = null;
        _panSt = { x: e.offsetX - _pan.x, y: e.offsetY - _pan.y };
        _canvas.style.cursor = 'grabbing';
        _refreshProps();
      }
    }
  }

  function _onMouseMove(e) {
    // Update rubber-band for connect mode
    const w = toWorld(e.offsetX, e.offsetY);
    _lastMouseCanvas.x = w.x;
    _lastMouseCanvas.y = w.y;

    if (_drag) {
      _drag.node.x = snap((e.offsetX - _drag.ox) / _scale);
      _drag.node.y = snap((e.offsetY - _drag.oy) / _scale);
      return;
    }
    if (_panSt) {
      _pan.x = e.offsetX - _panSt.x;
      _pan.y = e.offsetY - _panSt.y;
      return;
    }
    // Cursor shape
    if (_mode === 'select') {
      const n = nodeAt(e.offsetX, e.offsetY);
      _canvas.style.cursor = n ? 'pointer' : 'grab';
    }
  }

  function _onMouseUp() {
    if (_drag) { save(); }
    _drag = null;
    _panSt = null;
    _mouseDownPos = null;
    if (_mode === 'select') _canvas.style.cursor = 'grab';
  }

  function _onMouseLeave() {
    _drag = null; _panSt = null;
  }

  function _onDblClick(e) {
    const node = nodeAt(e.offsetX, e.offsetY);
    if (node) { _openConfig(node.id); return; }
    const edge = edgeAt(e.offsetX, e.offsetY);
    if (edge) { _inlineRenameEdge(edge); }
  }

  function _onCtxMenu(e) {
    e.preventDefault();
    const node = nodeAt(e.offsetX, e.offsetY);
    const edge = edgeAt(e.offsetX, e.offsetY);
    if (node) _showCtxMenu(e.offsetX, e.offsetY, node, null);
    else if (edge) _showCtxMenu(e.offsetX, e.offsetY, null, edge);
  }

  function _onWheel(e) {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 1/1.12;
    _scale = Math.max(0.15, Math.min(4, _scale * factor));
    _pan.x = e.offsetX - (e.offsetX - _pan.x) * factor;
    _pan.y = e.offsetY - (e.offsetY - _pan.y) * factor;
    _updateZoomLabel();
  }

  function _onKey(e) {
    // Don't steal keys from input fields
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return;
    if (e.key === 'v' || e.key === 'V') setMode('select');
    if (e.key === 'c' || e.key === 'C') setMode('connect');
    if (e.key === 'f' || e.key === 'F') fitView();
    if (e.key === '+' || e.key === '=') zoomIn();
    if (e.key === '-' || e.key === '_') zoomOut();
    if ((e.key === 'Delete' || e.key === 'Backspace') && _mode === 'select') {
      if (_sel) _deleteNode(_sel);
      else if (_selEdge) _deleteEdge(_selEdge);
    }
    if (e.key === 'Escape') {
      _connSrc = null; _addType = null;
      if (_mode === 'connect' || _mode === 'add') setMode('select');
      _hideCtxMenu();
    }
  }

  function _dismissCtx(e) {
    const m = document.getElementById('topoCtxMenu');
    if (m && !m.contains(e.target)) _hideCtxMenu();
  }

  /* ── Context menu ────────────────────────────────────────── */
  function _showCtxMenu(cx, cy, node, edge) {
    const m = document.getElementById('topoCtxMenu');
    if (!m) return;
    _sel = node ? node.id : _sel;
    _selEdge = edge ? edge.id : _selEdge;
    _refreshProps();

    let items = '';
    if (node) {
      const info = devInfo(node.type);
      items = `
        <div class="topo-ctx-item"><span>${info.icon}</span><strong>${node.label}</strong></div>
        <div class="topo-ctx-sep"></div>
        <div class="topo-ctx-item" onclick="TopologyView._openConfig('${node.id}')">⚙️ Configure</div>
        <div class="topo-ctx-item" onclick="TopologyView._ctxRename('${node.id}')">✏️ Rename</div>
        <div class="topo-ctx-item" onclick="TopologyView._ctxChangeType('${node.id}')">🔄 Change Type</div>
        <div class="topo-ctx-item" onclick="TopologyView._ctxToggleAlert('${node.id}')">${node.alert?'✅ Clear Alert':'🔴 Mark Alert'}</div>
        <div class="topo-ctx-sep"></div>
        <div class="topo-ctx-item danger" onclick="TopologyView._ctxDeleteNode('${node.id}')">🗑 Delete Device</div>`;
    } else if (edge) {
      const lt = LINK_TYPES.find(l=>l.id===edge.type);
      items = `
        <div class="topo-ctx-item"><strong>Link: ${lt?.label||edge.type}</strong></div>
        <div class="topo-ctx-sep"></div>
        <div class="topo-ctx-item" onclick="TopologyView._ctxRenameEdge('${edge.id}')">✏️ Set Label</div>
        ${LINK_TYPES.map(l=>`<div class="topo-ctx-item" onclick="TopologyView._ctxSetLinkType('${edge.id}','${l.id}')">
          <span style="width:24px;height:2px;background:${l.color};display:inline-block;margin-right:4px;vertical-align:middle;border-radius:1px"></span>${l.label}
        </div>`).join('')}
        <div class="topo-ctx-sep"></div>
        <div class="topo-ctx-item danger" onclick="TopologyView._ctxDeleteEdge('${edge.id}')">🗑 Delete Link</div>`;
    }

    m.innerHTML = items;
    // Position (clamp to canvas bounds)
    const wrap = document.getElementById('topoWrap');
    const ww = wrap?.offsetWidth || _W;
    const wh = wrap?.offsetHeight || _H;
    const mw = 170, mh = 30 * (items.match(/topo-ctx-item/g)||[]).length;
    m.style.left = Math.min(cx, ww - mw - 4) + 'px';
    m.style.top  = Math.min(cy, wh - mh - 4) + 'px';
    m.style.display = 'block';
  }

  function _hideCtxMenu() {
    const m = document.getElementById('topoCtxMenu');
    if (m) m.style.display = 'none';
  }

  /* ── Graph operations ────────────────────────────────────── */
  function _nextId(prefix) { return `${prefix}${_idSeq++}`; }

  function _placeNode(type, wx, wy) {
    const info = devInfo(type);
    const node = { id:_nextId('n'), type, label:info.label, ip:'', x:wx, y:wy, incidents:0, alert:false };
    _nodes.push(node);
    _sel = node.id;
    _refreshProps();
    save();
    // Remove highlight from palette
    document.querySelectorAll('.topo-dev-item').forEach(el => el.classList.remove('placing'));
  }

  function _addEdge(fromId, toId, type) {
    // Avoid duplicate edges
    if (_edges.find(e => (e.from===fromId&&e.to===toId)||(e.from===toId&&e.to===fromId))) return;
    _edges.push({ id:_nextId('e'), from:fromId, to:toId, type, label:'' });
    save();
  }

  function _deleteNode(id) {
    _nodes = _nodes.filter(n => n.id !== id);
    _edges = _edges.filter(e => e.from !== id && e.to !== id);
    if (_sel === id) _sel = null;
    _refreshProps(); save();
  }

  function _deleteEdge(id) {
    _edges = _edges.filter(e => e.id !== id);
    if (_selEdge === id) _selEdge = null;
    _refreshProps(); save();
  }

  /* ── Context menu actions ────────────────────────────────── */
  function _ctxRename(id) {
    _hideCtxMenu();
    const n = _nodes.find(x=>x.id===id); if (!n) return;
    const v = prompt('Rename device:', n.label);
    if (v !== null && v.trim()) { n.label = v.trim(); _refreshProps(); save(); }
  }
  function _ctxChangeType(id) {
    _hideCtxMenu();
    const n = _nodes.find(x=>x.id===id); if (!n) return;
    const all = DEVICES.flatMap(g=>g.items).map(d=>d.type);
    const v = prompt(`Change type (${all.join(', ')}):`, n.type);
    if (v && all.includes(v)) { n.type = v; _refreshProps(); save(); }
  }
  function _ctxToggleAlert(id) {
    _hideCtxMenu();
    const n = _nodes.find(x=>x.id===id); if (!n) return;
    n.alert = !n.alert; save();
  }
  function _ctxDeleteNode(id) { _hideCtxMenu(); _deleteNode(id); }
  function _ctxDeleteEdge(id) { _hideCtxMenu(); _deleteEdge(id); }
  function _ctxRenameEdge(id) {
    _hideCtxMenu();
    const e = _edges.find(x=>x.id===id); if (!e) return;
    const v = prompt('Link label:', e.label||'');
    if (v !== null) { e.label = v.trim(); save(); }
  }
  function _ctxSetLinkType(id, type) {
    _hideCtxMenu();
    const e = _edges.find(x=>x.id===id); if (!e) return;
    e.type = type; _refreshProps(); save();
  }

  /* ── Inline rename (dblclick) ────────────────────────────── */
  function _inlineRename(node) {
    _sel = node.id; _refreshProps();
    // Focus the label input in props panel
    setTimeout(() => {
      const inp = document.getElementById('propLabel');
      if (inp) { inp.focus(); inp.select(); }
    }, 50);
  }
  function _inlineRenameEdge(edge) {
    _selEdge = edge.id; _refreshProps();
    setTimeout(() => {
      const inp = document.getElementById('propEdgeLabel');
      if (inp) { inp.focus(); inp.select(); }
    }, 50);
  }

  /* ── Drag-and-drop from palette ─────────────────────────── */
  let _dragType = null;

  function _paletteDragStart(e, type) {
    _dragType = type;
    e.dataTransfer.effectAllowed = 'copy';
    e.dataTransfer.setData('text/plain', type);
  }

  function _canvasDragOver(e) {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
    const wrap = document.getElementById('topoWrap');
    if (wrap) wrap.classList.add('drag-over');
  }

  function _canvasDrop(e) {
    e.preventDefault();
    const wrap = document.getElementById('topoWrap');
    if (wrap) wrap.classList.remove('drag-over');
    const type = _dragType || e.dataTransfer.getData('text/plain');
    _dragType = null;
    if (!type || !_canvas) return;
    const rect = _canvas.getBoundingClientRect();
    const cx = e.clientX - rect.left;
    const cy = e.clientY - rect.top;
    const w = toWorld(cx, cy);
    _placeNode(type, snap(w.x), snap(w.y));
  }

  /* ── Device configuration modal (Cisco PT–style) ─────────── */
  let _cfgNodeId = null;

  function _defaultConfig(type) {
    const base = { hostname: '', description: '', location: '', contact: '' };
    if (type === 'router' || type === 'l3switch') return {
      ...base,
      interfaces: [
        { name:'GigabitEthernet0/0', ip:'', mask:'255.255.255.0', status:'up', desc:'' },
        { name:'GigabitEthernet0/1', ip:'', mask:'255.255.255.0', status:'down', desc:'' },
      ],
      routing: { rip: false, ospf: false, staticRoutes: [] },
      dhcp: { enabled: false, pool: '', startIp: '', endIp: '', gateway: '', dns: '' },
      nat: { enabled: false, inside: 'Gi0/0', outside: 'Gi0/1' },
    };
    if (type === 'switch') return {
      ...base,
      vlans: [{ id:1, name:'default', ports:'1-24' }],
      stp: { enabled: true, mode: 'PVST' },
      portChannels: [],
    };
    if (type === 'firewall' || type === 'waf' || type === 'ids') return {
      ...base,
      zones: [{ name:'inside', iface:'eth0' }, { name:'outside', iface:'eth1' }],
      policies: [],
      nat: { enabled: false },
      vpn: { ipsec: false, ssl: false, peerIp: '', psk: '' },
    };
    if (type === 'vpn') return {
      ...base,
      tunnel: { mode: 'ipsec', peerIp: '', psk: '', localNet: '', remoteNet: '' },
      ssl: { enabled: false, port: 443 },
    };
    if (type === 'server' || type === 'webserver' || type === 'mailserver') return {
      ...base,
      services: { http: false, https: false, ftp: false, dns: false, dhcp: false, smtp: false, imap: false },
      ip: '', mask: '255.255.255.0', gateway: '', dns: '',
      dnsRecords: [],
    };
    if (type === 'database') return {
      ...base,
      engine: 'MySQL', port: 3306, ip: '', mask: '255.255.255.0', gateway: '',
      databases: [],
    };
    if (type === 'pc' || type === 'laptop') return {
      ...base,
      ipConfig: { mode: 'dhcp', ip: '', mask: '255.255.255.0', gateway: '', dns: '' },
      apps: [],
    };
    if (type === 'wap') return {
      ...base,
      wireless: { ssid: '', band: '2.4GHz', channel: 'auto', security: 'WPA2', password: '', hidden: false },
      ip: '', mask: '255.255.255.0', gateway: '',
    };
    if (type === 'phone') return {
      ...base,
      voip: { extension: '', codec: 'G.711', vlan: '' },
      ip: '', gateway: '',
    };
    return { ...base };
  }

  function _openConfig(nodeId) {
    const n = _nodes.find(x => x.id === nodeId);
    if (!n) return;
    _cfgNodeId = nodeId;
    if (!n.config) n.config = _defaultConfig(n.type);

    // Remove any existing modal
    const existing = document.getElementById('topoConfigModal');
    if (existing) existing.remove();

    const info = devInfo(n.type);
    const tabs = _cfgTabs(n);

    const modalHtml = `
<div id="topoConfigModal" style="
  position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,0.65);
  display:flex;align-items:center;justify-content:center;backdrop-filter:blur(4px)">
  <div style="
    background:#161b22;border:1px solid #30363d;border-radius:12px;
    width:680px;max-width:95vw;max-height:90vh;display:flex;flex-direction:column;
    box-shadow:0 24px 80px rgba(0,0,0,0.7);overflow:hidden">
    <!-- Header -->
    <div style="display:flex;align-items:center;gap:12px;padding:16px 20px;
      border-bottom:1px solid #30363d;flex-shrink:0">
      <div style="width:36px;height:36px;border-radius:8px;background:${info.color}22;
        display:flex;align-items:center;justify-content:center;font-size:18px">${info.icon}</div>
      <div>
        <div style="font-size:14px;font-weight:600;color:#e6edf3">${n.label}</div>
        <div style="font-size:11px;color:#8b949e">${info.label} — Device Configuration</div>
      </div>
      <button onclick="TopologyView._closeConfig()" style="
        margin-left:auto;background:none;border:none;color:#8b949e;font-size:18px;
        cursor:pointer;padding:4px 8px;border-radius:6px">✕</button>
    </div>
    <!-- Tab bar -->
    <div id="cfgTabBar" style="display:flex;gap:0;padding:0 20px;
      border-bottom:1px solid #30363d;flex-shrink:0;overflow-x:auto">
      ${tabs.map((t, i) => `
        <button class="cfg-tab" data-idx="${i}" onclick="TopologyView._cfgSwitchTab(${i})"
          style="background:none;border:none;border-bottom:2px solid ${i===0?'#f97316':'transparent'};
          color:${i===0?'#f97316':'#8b949e'};padding:10px 14px;cursor:pointer;
          font-size:12px;font-weight:600;white-space:nowrap;transition:color .15s">${t.label}</button>
      `).join('')}
    </div>
    <!-- Tab body -->
    <div id="cfgTabBody" style="flex:1;overflow-y:auto;padding:20px 20px 24px">
      ${tabs[0]?.html || ''}
    </div>
    <!-- Footer -->
    <div style="display:flex;gap:8px;justify-content:flex-end;padding:14px 20px;
      border-top:1px solid #30363d;flex-shrink:0">
      <button onclick="TopologyView._closeConfig()" style="
        padding:7px 18px;border-radius:7px;border:1px solid #30363d;
        background:none;color:#8b949e;cursor:pointer;font-size:13px">Cancel</button>
      <button onclick="TopologyView._saveConfig()" style="
        padding:7px 18px;border-radius:7px;border:1px solid rgba(249,115,22,.4);
        background:rgba(249,115,22,.1);color:#f97316;cursor:pointer;font-size:13px;font-weight:600">
        ✓ Apply &amp; Save</button>
    </div>
  </div>
</div>`;
    document.body.insertAdjacentHTML('beforeend', modalHtml);
  }

  function _cfgTabs(n) {
    const cfg = n.config || {};
    const tabs = [];

    // Basic tab — all devices
    tabs.push({ label: '⚙ Basic', html: `
      <div style="display:flex;flex-direction:column;gap:14px">
        ${_cfgField('Hostname / Label', 'cfg_hostname', n.label)}
        ${_cfgField('IP Address', 'cfg_ip', n.ip || '')}
        ${_cfgField('Description', 'cfg_description', cfg.description || '')}
        ${_cfgField('Location', 'cfg_location', cfg.location || '')}
        ${_cfgField('Contact', 'cfg_contact', cfg.contact || '')}
        <div style="display:flex;gap:12px;align-items:center">
          <label style="font-size:12px;color:#8b949e;width:140px;flex-shrink:0">Alert State</label>
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
            <input type="checkbox" id="cfg_alert" ${n.alert ? 'checked' : ''} style="accent-color:#ef4444">
            Mark device as alert / compromised
          </label>
        </div>
      </div>` });

    // Interfaces tab — routers, L3 switches
    if (['router','l3switch'].includes(n.type) && cfg.interfaces) {
      tabs.push({ label: '🔌 Interfaces', html: `
        <div style="display:flex;flex-direction:column;gap:10px">
          ${(cfg.interfaces).map((ifc, i) => `
          <div style="background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:14px">
            <div style="font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:10px">${ifc.name}</div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
              ${_cfgField('IP Address', `cfg_ifc_ip_${i}`, ifc.ip)}
              ${_cfgField('Subnet Mask', `cfg_ifc_mask_${i}`, ifc.mask)}
              ${_cfgField('Description', `cfg_ifc_desc_${i}`, ifc.desc)}
              <div>
                <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">Status</label>
                <select id="cfg_ifc_status_${i}" style="${_cfgSelectStyle()}">
                  <option value="up" ${ifc.status==='up'?'selected':''}>Up</option>
                  <option value="down" ${ifc.status==='down'?'selected':''}>Down (shutdown)</option>
                  <option value="admin-down" ${ifc.status==='admin-down'?'selected':''}>Admin Down</option>
                </select>
              </div>
            </div>
          </div>`).join('')}
        </div>` });
    }

    // VLAN tab — L2/L3 switches
    if (['switch','l3switch'].includes(n.type) && cfg.vlans) {
      tabs.push({ label: '📋 VLANs', html: `
        <div style="display:flex;flex-direction:column;gap:10px">
          <div style="font-size:12px;color:#8b949e;margin-bottom:4px">Configure VLANs for this switch.</div>
          ${(cfg.vlans).map((v, i) => `
          <div style="display:grid;grid-template-columns:80px 1fr 1fr;gap:10px;
            background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:12px">
            ${_cfgField('VLAN ID', `cfg_vlan_id_${i}`, v.id)}
            ${_cfgField('Name', `cfg_vlan_name_${i}`, v.name)}
            ${_cfgField('Ports', `cfg_vlan_ports_${i}`, v.ports)}
          </div>`).join('')}
          <button onclick="TopologyView._cfgAddVlan()" style="
            padding:6px 14px;border-radius:6px;border:1px dashed #30363d;background:none;
            color:#8b949e;cursor:pointer;font-size:12px;align-self:flex-start">+ Add VLAN</button>
        </div>` });
    }

    // Routing tab — router, L3 switch
    if (['router','l3switch'].includes(n.type) && cfg.routing) {
      tabs.push({ label: '🗺 Routing', html: `
        <div style="display:flex;flex-direction:column;gap:16px">
          <div style="display:flex;gap:20px">
            <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
              <input type="checkbox" id="cfg_rip" ${cfg.routing.rip?'checked':''} style="accent-color:#0ea5e9">
              Enable RIP
            </label>
            <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
              <input type="checkbox" id="cfg_ospf" ${cfg.routing.ospf?'checked':''} style="accent-color:#0ea5e9">
              Enable OSPF
            </label>
          </div>
          <div>
            <div style="font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:8px">Static Routes</div>
            ${(cfg.routing.staticRoutes||[]).map((r,i) => `
              <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:8px">
                ${_cfgField('Network', `cfg_rt_net_${i}`, r.network)}
                ${_cfgField('Mask', `cfg_rt_mask_${i}`, r.mask)}
                ${_cfgField('Next Hop', `cfg_rt_nh_${i}`, r.nexthop)}
              </div>`).join('')}
            <button onclick="TopologyView._cfgAddRoute()" style="
              padding:6px 14px;border-radius:6px;border:1px dashed #30363d;background:none;
              color:#8b949e;cursor:pointer;font-size:12px">+ Add Static Route</button>
          </div>
        </div>` });
    }

    // DHCP tab
    if (['router','server'].includes(n.type) && cfg.dhcp !== undefined) {
      tabs.push({ label: '📡 DHCP', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
            <input type="checkbox" id="cfg_dhcp_en" ${cfg.dhcp?.enabled?'checked':''} style="accent-color:#0ea5e9">
            Enable DHCP Server
          </label>
          ${_cfgField('DHCP Pool Name', 'cfg_dhcp_pool', cfg.dhcp?.pool||'')}
          ${_cfgField('Start IP', 'cfg_dhcp_start', cfg.dhcp?.startIp||'')}
          ${_cfgField('End IP', 'cfg_dhcp_end', cfg.dhcp?.endIp||'')}
          ${_cfgField('Default Gateway', 'cfg_dhcp_gw', cfg.dhcp?.gateway||'')}
          ${_cfgField('DNS Server', 'cfg_dhcp_dns', cfg.dhcp?.dns||'')}
        </div>` });
    }

    // Firewall / Policy tab
    if (['firewall','waf','ids'].includes(n.type)) {
      tabs.push({ label: '🔒 Policies', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          <div>
            <div style="font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:8px">Security Zones</div>
            ${(cfg.zones||[]).map((z,i) => `
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px">
                ${_cfgField('Zone Name', `cfg_zone_name_${i}`, z.name)}
                ${_cfgField('Interface', `cfg_zone_iface_${i}`, z.iface)}
              </div>`).join('')}
          </div>
          <div>
            <div style="font-size:12px;font-weight:600;color:#e6edf3;margin-bottom:8px">VPN</div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
                <input type="checkbox" id="cfg_ipsec" ${cfg.vpn?.ipsec?'checked':''} style="accent-color:#0ea5e9">
                IPSec VPN
              </label>
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
                <input type="checkbox" id="cfg_sslvpn" ${cfg.vpn?.ssl?'checked':''} style="accent-color:#0ea5e9">
                SSL VPN
              </label>
              ${_cfgField('Peer IP', 'cfg_vpn_peer', cfg.vpn?.peerIp||'')}
              ${_cfgField('Pre-Shared Key', 'cfg_vpn_psk', cfg.vpn?.psk||'')}
            </div>
          </div>
        </div>` });
    }

    // VPN Gateway tab
    if (n.type === 'vpn') {
      tabs.push({ label: '🔑 VPN Config', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          <div>
            <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">Tunnel Mode</label>
            <select id="cfg_vpn_mode" style="${_cfgSelectStyle()}">
              <option value="ipsec" ${cfg.tunnel?.mode==='ipsec'?'selected':''}>IPSec</option>
              <option value="ssl" ${cfg.tunnel?.mode==='ssl'?'selected':''}>SSL/TLS</option>
              <option value="gre" ${cfg.tunnel?.mode==='gre'?'selected':''}>GRE Tunnel</option>
            </select>
          </div>
          ${_cfgField('Peer IP', 'cfg_tun_peer', cfg.tunnel?.peerIp||'')}
          ${_cfgField('Pre-Shared Key', 'cfg_tun_psk', cfg.tunnel?.psk||'')}
          ${_cfgField('Local Network', 'cfg_tun_local', cfg.tunnel?.localNet||'')}
          ${_cfgField('Remote Network', 'cfg_tun_remote', cfg.tunnel?.remoteNet||'')}
        </div>` });
    }

    // Services tab — server types
    if (['server','webserver','mailserver','database'].includes(n.type)) {
      const svcs = cfg.services || {};
      tabs.push({ label: '🖧 Services', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          ${_cfgField('IP Address', 'cfg_svc_ip', cfg.ip||n.ip||'')}
          ${_cfgField('Subnet Mask', 'cfg_svc_mask', cfg.mask||'255.255.255.0')}
          ${_cfgField('Default Gateway', 'cfg_svc_gw', cfg.gateway||'')}
          ${_cfgField('DNS Server', 'cfg_svc_dns', cfg.dns||'')}
          <div style="font-size:12px;font-weight:600;color:#e6edf3;margin-top:4px">Services</div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
            ${['http','https','ftp','dns','dhcp','smtp','imap'].map(s => `
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
                <input type="checkbox" id="cfg_svc_${s}" ${svcs[s]?'checked':''} style="accent-color:#0ea5e9">
                ${s.toUpperCase()}
              </label>`).join('')}
          </div>
        </div>` });
    }

    // Desktop tab — PC, laptop
    if (['pc','laptop'].includes(n.type)) {
      const ipc = cfg.ipConfig || {};
      tabs.push({ label: '🖥 Desktop', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          <div>
            <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">IP Configuration</label>
            <div style="display:flex;gap:12px;margin-bottom:10px">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
                <input type="radio" name="ipmode" value="dhcp" id="cfg_ip_dhcp" ${ipc.mode!=='static'?'checked':''} style="accent-color:#0ea5e9">
                DHCP (auto)
              </label>
              <label style="display:flex;align-items:center;gap-6px;font-size:12px;color:#e6edf3;cursor:pointer">
                <input type="radio" name="ipmode" value="static" id="cfg_ip_static" ${ipc.mode==='static'?'checked':''} style="accent-color:#0ea5e9">
                Static
              </label>
            </div>
          </div>
          ${_cfgField('IP Address', 'cfg_desk_ip', ipc.ip||'')}
          ${_cfgField('Subnet Mask', 'cfg_desk_mask', ipc.mask||'255.255.255.0')}
          ${_cfgField('Default Gateway', 'cfg_desk_gw', ipc.gateway||'')}
          ${_cfgField('DNS Server', 'cfg_desk_dns', ipc.dns||'')}
        </div>` });
    }

    // Wireless tab — access point
    if (n.type === 'wap') {
      const w = cfg.wireless || {};
      tabs.push({ label: '📶 Wireless', html: `
        <div style="display:flex;flex-direction:column;gap:14px">
          ${_cfgField('SSID (Network Name)', 'cfg_ssid', w.ssid||'')}
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
            <div>
              <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">Band</label>
              <select id="cfg_band" style="${_cfgSelectStyle()}">
                <option value="2.4GHz" ${w.band==='2.4GHz'?'selected':''}>2.4 GHz</option>
                <option value="5GHz" ${w.band==='5GHz'?'selected':''}>5 GHz</option>
                <option value="dual" ${w.band==='dual'?'selected':''}>Dual Band</option>
              </select>
            </div>
            <div>
              <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">Channel</label>
              <select id="cfg_channel" style="${_cfgSelectStyle()}">
                <option value="auto" ${w.channel==='auto'?'selected':''}>Auto</option>
                ${[1,2,3,4,5,6,7,8,9,10,11].map(c=>`<option value="${c}" ${w.channel==c?'selected':''}>${c}</option>`).join('')}
              </select>
            </div>
            <div>
              <label style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">Security</label>
              <select id="cfg_wlan_sec" style="${_cfgSelectStyle()}">
                <option value="Open" ${w.security==='Open'?'selected':''}>Open (No Auth)</option>
                <option value="WPA2" ${w.security==='WPA2'?'selected':''}>WPA2-PSK</option>
                <option value="WPA3" ${w.security==='WPA3'?'selected':''}>WPA3-SAE</option>
                <option value="WEP" ${w.security==='WEP'?'selected':''}>WEP (legacy)</option>
              </select>
            </div>
          </div>
          ${_cfgField('Passphrase / PSK', 'cfg_wlan_pw', w.password||'')}
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:#e6edf3;cursor:pointer">
            <input type="checkbox" id="cfg_hidden" ${w.hidden?'checked':''} style="accent-color:#0ea5e9">
            Hidden SSID (do not broadcast)
          </label>
          ${_cfgField('Management IP', 'cfg_ap_ip', cfg.ip||n.ip||'')}
        </div>` });
    }

    return tabs;
  }

  function _cfgField(label, id, value) {
    const escaped = String(value).replace(/"/g, '&quot;');
    return `
      <div>
        <label for="${id}" style="font-size:11px;color:#8b949e;display:block;margin-bottom:4px">${label}</label>
        <input id="${id}" value="${escaped}" style="${_cfgInputStyle()}">
      </div>`;
  }

  function _cfgInputStyle() {
    return 'width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;border-radius:6px;' +
      'padding:7px 10px;color:#e6edf3;font-size:12px;font-family:JetBrains Mono,monospace;outline:none';
  }

  function _cfgSelectStyle() {
    return 'width:100%;background:#0d1117;border:1px solid #30363d;border-radius:6px;' +
      'padding:7px 10px;color:#e6edf3;font-size:12px;outline:none';
  }

  function _cfgSwitchTab(idx) {
    const n = _nodes.find(x => x.id === _cfgNodeId);
    if (!n) return;
    if (!n.config) n.config = _defaultConfig(n.type);
    const tabs = _cfgTabs(n);
    if (!tabs[idx]) return;
    // Update content
    const body = document.getElementById('cfgTabBody');
    if (body) body.innerHTML = tabs[idx].html;
    // Update tab bar active state
    document.querySelectorAll('.cfg-tab').forEach((btn, i) => {
      btn.style.borderBottomColor = i === idx ? '#f97316' : 'transparent';
      btn.style.color = i === idx ? '#f97316' : '#8b949e';
    });
  }

  function _cfgAddVlan() {
    const n = _nodes.find(x => x.id === _cfgNodeId);
    if (!n || !n.config) return;
    n.config.vlans = n.config.vlans || [];
    n.config.vlans.push({ id: n.config.vlans.length + 2, name: 'vlan' + (n.config.vlans.length + 2), ports: '' });
    _cfgSwitchTab(1);
  }

  function _cfgAddRoute() {
    const n = _nodes.find(x => x.id === _cfgNodeId);
    if (!n || !n.config) return;
    n.config.routing.staticRoutes = n.config.routing.staticRoutes || [];
    n.config.routing.staticRoutes.push({ network: '', mask: '', nexthop: '' });
    const tabs = _cfgTabs(n);
    // Find routing tab index
    const idx = tabs.findIndex(t => t.label.includes('Routing'));
    if (idx >= 0) _cfgSwitchTab(idx);
  }

  function _saveConfig() {
    const n = _nodes.find(x => x.id === _cfgNodeId);
    if (!n) { _closeConfig(); return; }
    if (!n.config) n.config = _defaultConfig(n.type);

    // Read basic fields
    const getVal = id => { const el = document.getElementById(id); return el ? el.value : null; };
    const getChk = id => { const el = document.getElementById(id); return el ? el.checked : false; };

    const hostname = getVal('cfg_hostname');
    if (hostname) { n.label = hostname; }
    n.ip = getVal('cfg_ip') || n.ip;
    n.alert = getChk('cfg_alert');
    n.config.description = getVal('cfg_description') || '';
    n.config.location = getVal('cfg_location') || '';
    n.config.contact = getVal('cfg_contact') || '';

    // Interfaces
    if (n.config.interfaces) {
      n.config.interfaces.forEach((ifc, i) => {
        ifc.ip = getVal(`cfg_ifc_ip_${i}`) ?? ifc.ip;
        ifc.mask = getVal(`cfg_ifc_mask_${i}`) ?? ifc.mask;
        ifc.desc = getVal(`cfg_ifc_desc_${i}`) ?? ifc.desc;
        const stEl = document.getElementById(`cfg_ifc_status_${i}`);
        if (stEl) ifc.status = stEl.value;
      });
    }

    // VLANs
    if (n.config.vlans) {
      n.config.vlans.forEach((v, i) => {
        v.id = getVal(`cfg_vlan_id_${i}`) ?? v.id;
        v.name = getVal(`cfg_vlan_name_${i}`) ?? v.name;
        v.ports = getVal(`cfg_vlan_ports_${i}`) ?? v.ports;
      });
    }

    // Routing
    if (n.config.routing) {
      n.config.routing.rip = getChk('cfg_rip');
      n.config.routing.ospf = getChk('cfg_ospf');
      if (n.config.routing.staticRoutes) {
        n.config.routing.staticRoutes.forEach((r, i) => {
          r.network = getVal(`cfg_rt_net_${i}`) ?? r.network;
          r.mask = getVal(`cfg_rt_mask_${i}`) ?? r.mask;
          r.nexthop = getVal(`cfg_rt_nh_${i}`) ?? r.nexthop;
        });
      }
    }

    // DHCP
    if (n.config.dhcp !== undefined) {
      n.config.dhcp = n.config.dhcp || {};
      n.config.dhcp.enabled = getChk('cfg_dhcp_en');
      n.config.dhcp.pool = getVal('cfg_dhcp_pool') || '';
      n.config.dhcp.startIp = getVal('cfg_dhcp_start') || '';
      n.config.dhcp.endIp = getVal('cfg_dhcp_end') || '';
      n.config.dhcp.gateway = getVal('cfg_dhcp_gw') || '';
      n.config.dhcp.dns = getVal('cfg_dhcp_dns') || '';
    }

    // Firewall VPN
    if (n.config.vpn !== undefined) {
      n.config.vpn = n.config.vpn || {};
      n.config.vpn.ipsec = getChk('cfg_ipsec');
      n.config.vpn.ssl = getChk('cfg_sslvpn');
      n.config.vpn.peerIp = getVal('cfg_vpn_peer') || '';
      n.config.vpn.psk = getVal('cfg_vpn_psk') || '';
    }

    // VPN gateway
    if (n.config.tunnel !== undefined) {
      n.config.tunnel = n.config.tunnel || {};
      const modeEl = document.getElementById('cfg_vpn_mode');
      if (modeEl) n.config.tunnel.mode = modeEl.value;
      n.config.tunnel.peerIp = getVal('cfg_tun_peer') || '';
      n.config.tunnel.psk = getVal('cfg_tun_psk') || '';
      n.config.tunnel.localNet = getVal('cfg_tun_local') || '';
      n.config.tunnel.remoteNet = getVal('cfg_tun_remote') || '';
    }

    // Services
    if (n.config.services !== undefined) {
      n.config.ip = getVal('cfg_svc_ip') || '';
      n.config.mask = getVal('cfg_svc_mask') || '';
      n.config.gateway = getVal('cfg_svc_gw') || '';
      n.config.dns = getVal('cfg_svc_dns') || '';
      ['http','https','ftp','dns','dhcp','smtp','imap'].forEach(s => {
        n.config.services[s] = getChk(`cfg_svc_${s}`);
      });
    }

    // Desktop / PC
    if (n.config.ipConfig !== undefined) {
      n.config.ipConfig = n.config.ipConfig || {};
      const dhcpEl = document.getElementById('cfg_ip_dhcp');
      n.config.ipConfig.mode = dhcpEl && dhcpEl.checked ? 'dhcp' : 'static';
      n.config.ipConfig.ip = getVal('cfg_desk_ip') || '';
      n.config.ipConfig.mask = getVal('cfg_desk_mask') || '';
      n.config.ipConfig.gateway = getVal('cfg_desk_gw') || '';
      n.config.ipConfig.dns = getVal('cfg_desk_dns') || '';
    }

    // Wireless
    if (n.config.wireless !== undefined) {
      n.config.wireless = n.config.wireless || {};
      n.config.wireless.ssid = getVal('cfg_ssid') || '';
      const bandEl = document.getElementById('cfg_band');
      if (bandEl) n.config.wireless.band = bandEl.value;
      const chEl = document.getElementById('cfg_channel');
      if (chEl) n.config.wireless.channel = chEl.value;
      const secEl = document.getElementById('cfg_wlan_sec');
      if (secEl) n.config.wireless.security = secEl.value;
      n.config.wireless.password = getVal('cfg_wlan_pw') || '';
      n.config.wireless.hidden = getChk('cfg_hidden');
      n.config.ip = getVal('cfg_ap_ip') || '';
    }

    save();
    _refreshProps();
    _closeConfig();
  }

  function _closeConfig() {
    const m = document.getElementById('topoConfigModal');
    if (m) m.remove();
    _cfgNodeId = null;
  }

  /* ── Properties panel ────────────────────────────────────── */
  function _refreshProps() {
    const panel = document.getElementById('topoPropContent');
    if (!panel) return;

    if (_sel) {
      const n = _nodes.find(x=>x.id===_sel);
      if (!n) { panel.innerHTML = ''; return; }
      const info = devInfo(n.type);
      const typeOpts = DEVICES.flatMap(g=>g.items).map(d=>
        `<option value="${d.type}" ${d.type===n.type?'selected':''}>${d.label}</option>`).join('');
      const linkOpts2 = LINK_TYPES.map(l=>
        `<option value="${l.id}" ${l.id===_linkType?'selected':''}>${l.label}</option>`).join('');
      panel.innerHTML = `
        <div style="display:flex;align-items:center;gap:10px;padding:12px 14px">
          <div class="topo-icon-badge" style="background:${info.color}22;color:${info.color}">${info.icon}</div>
          <div style="font-size:12px;font-weight:600;color:var(--fg,#e6edf3)">${n.label}</div>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Label</label>
          <input class="topo-prop-input" id="propLabel" value="${n.label.replace(/"/g,'&quot;')}"
            oninput="TopologyView._propUpdate('label',this.value)">
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Device Type</label>
          <select class="topo-prop-select" onchange="TopologyView._propUpdate('type',this.value)">${typeOpts}</select>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">IP / Hostname</label>
          <input class="topo-prop-input" id="propIP" value="${n.ip||''}"
            placeholder="e.g. 192.168.1.1" oninput="TopologyView._propUpdate('ip',this.value)">
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Node ID</label>
          <div style="font-size:11px;font-family:monospace;color:var(--text-muted,#8b949e)">${n.id}</div>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Position</label>
          <div style="display:flex;gap:4px">
            <input class="topo-prop-input" style="width:50%" placeholder="X" value="${Math.round(n.x)}"
              oninput="TopologyView._propCoord('x',+this.value)">
            <input class="topo-prop-input" style="width:50%" placeholder="Y" value="${Math.round(n.y)}"
              oninput="TopologyView._propCoord('y',+this.value)">
          </div>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Alert State</label>
          <label class="topo-lbl" style="font-size:12px">
            <input type="checkbox" ${n.alert?'checked':''} style="accent-color:#ef4444"
              onchange="TopologyView._propUpdate('alert',this.checked)">
            Mark as Alert
          </label>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Incidents</label>
          <input class="topo-prop-input" type="number" min="0" value="${n.incidents||0}"
            oninput="TopologyView._propUpdate('incidents',+this.value)">
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Default Link Type</label>
          <select class="topo-prop-select" onchange="TopologyView.setLinkType(this.value)">${linkOpts2}</select>
        </div>
        <div class="topo-prop-actions">
          <button class="topo-btn-full topo-btn-primary" onclick="TopologyView._openConfig('${n.id}')">
            ⚙ Configure Device
          </button>
          <button class="topo-btn-full topo-btn-primary" onclick="TopologyView.setMode('connect');TopologyView._connFrom('${n.id}')">
            ⟵⟶ Draw Link from here
          </button>
          <button class="topo-btn-full topo-btn-danger" onclick="TopologyView._ctxDeleteNode('${n.id}')">
            🗑 Delete Device
          </button>
        </div>`;

    } else if (_selEdge) {
      const e = _edges.find(x=>x.id===_selEdge);
      if (!e) { panel.innerHTML = ''; return; }
      const a = _nodes.find(n=>n.id===e.from);
      const b = _nodes.find(n=>n.id===e.to);
      const lt = LINK_TYPES.find(l=>l.id===e.type);
      const typeOpts = LINK_TYPES.map(l=>
        `<option value="${l.id}" ${l.id===e.type?'selected':''}>${l.label}</option>`).join('');
      panel.innerHTML = `
        <div style="padding:12px 14px">
          <div style="font-size:12px;font-weight:600;color:var(--fg,#e6edf3)">Link</div>
          <div style="font-size:11px;color:var(--text-muted,#8b949e)">${a?.label||e.from} → ${b?.label||e.to}</div>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Link Type</label>
          <select class="topo-prop-select" onchange="TopologyView._edgeProp('type',this.value)">${typeOpts}</select>
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Label</label>
          <input class="topo-prop-input" id="propEdgeLabel" value="${e.label||''}"
            placeholder="e.g. 10G, 100Mbps" oninput="TopologyView._edgeProp('label',this.value)">
        </div>
        <div class="topo-prop-row">
          <label class="topo-prop-label">Link Color</label>
          <div style="width:20px;height:8px;border-radius:4px;background:${lt?.color||'#888'};margin-top:4px"></div>
        </div>
        <div class="topo-prop-actions">
          <button class="topo-btn-full topo-btn-danger" onclick="TopologyView._ctxDeleteEdge('${e.id}')">
            🗑 Delete Link
          </button>
        </div>`;
    } else {
      panel.innerHTML = `
        <div style="color:var(--text-muted,#8b949e);font-size:12px;text-align:center;padding:24px 8px">
          Select a device or link to view and edit its properties.
        </div>
        <div style="padding:10px 14px;border-top:1px solid var(--border,#30363d);margin-top:8px">
          <div style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted,#8b949e);margin-bottom:8px">Topology Stats</div>
          <div style="display:flex;flex-direction:column;gap:6px;font-size:12px;color:var(--fg,#e6edf3)">
            <div style="display:flex;justify-content:space-between"><span>Devices</span><strong>${_nodes.length}</strong></div>
            <div style="display:flex;justify-content:space-between"><span>Links</span><strong>${_edges.length}</strong></div>
            <div style="display:flex;justify-content:space-between"><span>Alerts</span><strong style="color:#ef4444">${_nodes.filter(n=>n.alert||n.incidents>0).length}</strong></div>
            <div style="display:flex;justify-content:space-between"><span>Threat Links</span><strong style="color:#f97316">${_edges.filter(e=>e.type==='threat'||e.type==='alert').length}</strong></div>
          </div>
        </div>`;
    }
  }

  function _propUpdate(key, val) {
    const n = _nodes.find(x=>x.id===_sel); if (!n) return;
    n[key] = val;
    save();
  }
  function _propCoord(axis, val) {
    const n = _nodes.find(x=>x.id===_sel); if (!n) return;
    if (!isNaN(val)) { n[axis] = val; save(); }
  }
  function _edgeProp(key, val) {
    const e = _edges.find(x=>x.id===_selEdge); if (!e) return;
    e[key] = val;
    _refreshProps(); save();
  }

  /* ── Mode management ─────────────────────────────────────── */
  function setMode(m) {
    _mode = m; _connSrc = null; _addType = null;
    document.querySelectorAll('.topo-tool').forEach(b => b.classList.remove('active'));
    const btn = document.getElementById(`tool-${m}`);
    if (btn) btn.classList.add('active');
    const wrap = document.getElementById('topoWrap');
    if (wrap) wrap.className = `topo-canvas-wrap mode-${m}`;
    document.querySelectorAll('.topo-dev-item').forEach(el => el.classList.remove('placing'));
    _updateModeBadge();

    const hints = {
      select:'Click to select. Drag to move. Scroll to zoom. Right-click for options.',
      connect:'Click a device to start a link. Click destination to connect. ESC to cancel.',
      add:'Click on the canvas to place the selected device.',
      delete:'Click any device or link to delete it. ESC to cancel.',
    };
    _setHint(hints[m] || '');
  }

  function _paletteClick(type) {
    _addType = type;
    setMode('add');
    document.querySelectorAll('.topo-dev-item').forEach(el =>
      el.classList.toggle('placing', el.dataset.type === type));
    _setHint(`Click on the canvas to place: ${devInfo(type).label}. ESC to cancel.`);
  }

  function _connFrom(nodeId) {
    _connSrc = nodeId;
    _setHint('Now click the destination device to complete the link.');
    _updateModeBadge();
  }

  function _updateModeBadge() {
    const badge = document.getElementById('topoModeLabel');
    if (!badge) return;
    if (_mode === 'connect') {
      badge.textContent = _connSrc ? '🔗 Click destination…' : '🔗 Connect Mode — click source';
      badge.style.display = 'block';
    } else if (_mode === 'add' && _addType) {
      badge.textContent = `➕ Placing: ${devInfo(_addType).label}`;
      badge.style.display = 'block';
    } else if (_mode === 'delete') {
      badge.textContent = '🗑 Delete Mode — click to remove';
      badge.style.display = 'block';
    } else {
      badge.style.display = 'none';
    }
  }

  function _setHint(text) {
    const h = document.getElementById('topoHint'); if (h) h.textContent = text;
  }

  function setLinkType(t) {
    _linkType = t;
    const sel = document.getElementById('topoLinkSel');
    if (sel) sel.value = t;
  }

  function toggleSnap(v)   { _snapGrid   = v; }
  function toggleLabels(v) { _showLabels = v; }
  function toggleIPs(v)    { _showIPs    = v; }

  /* ── Zoom / Fit ──────────────────────────────────────────── */
  function fitView() {
    if (!_canvas || !_nodes.length) return;
    const W = _canvas.width, H = _canvas.height, pad = 80;
    const xs = _nodes.map(n=>n.x), ys = _nodes.map(n=>n.y);
    const minX = Math.min(...xs), maxX = Math.max(...xs);
    const minY = Math.min(...ys), maxY = Math.max(...ys);
    const bW = (maxX-minX) || 200, bH = (maxY-minY) || 200;
    _scale = Math.min((W-pad*2)/bW, (H-pad*2)/bH, 1.4);
    _pan   = { x:(W-bW*_scale)/2 - minX*_scale, y:(H-bH*_scale)/2 - minY*_scale };
    _updateZoomLabel();
  }

  function zoomIn()  { _scale = Math.min(4, _scale * 1.2); _updateZoomLabel(); }
  function zoomOut() { _scale = Math.max(0.15, _scale * 0.8); _updateZoomLabel(); }

  function _updateZoomLabel() {
    const el = document.getElementById('topoZoomLabel');
    if (el) el.textContent = Math.round(_scale * 100) + '%';
  }

  /* ── Export PNG ──────────────────────────────────────────── */
  function _exportPNG() {
    if (!_canvas) return;
    const link = document.createElement('a');
    link.download = 'network-topology.png';
    link.href = _canvas.toDataURL('image/png');
    link.click();
  }

  function _loadDefaultTopo() {
    if (!confirm('Replace current topology with the default example?')) return;
    loadDefault();
    _sel = null; _selEdge = null;
    _refreshProps();
    fitView();
  }

  function _clearAll() { clearAll(); }

  /* ── Public interface ────────────────────────────────────── */
  return {
    render, mount, unmount,
    setMode, setLinkType,
    _paletteClick, _connFrom,
    _paletteDragStart, _canvasDragOver, _canvasDrop,
    _openConfig, _closeConfig, _saveConfig, _cfgSwitchTab,
    _cfgAddVlan, _cfgAddRoute,
    toggleSnap, toggleLabels, toggleIPs,
    zoomIn, zoomOut, fitView,
    _exportPNG, _loadDefaultTopo, _clearAll,
    _propUpdate, _propCoord, _edgeProp,
    _ctxRename, _ctxChangeType, _ctxToggleAlert, _ctxDeleteNode,
    _ctxRenameEdge, _ctxSetLinkType, _ctxDeleteEdge,
    // legacy compat
    exportMap() { _exportPNG(); },
    applyFilter() {},
  };
})();

'use strict';
/* ============================================================
 * 经典大富翁 · 联机服务器（零依赖，纯 Node.js）
 * 运行：node server.js    默认端口 3000
 * ============================================================ */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

const PORT = Number(process.env.PORT) || 80;
/* 本地运行用 ./public，云端扁平部署（index.html 与 server.js 同级）也能跑 */
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public', 'index.html'))
  ? path.join(__dirname, 'public')
  : __dirname;

/* qrcode 依赖：云上装在根 node_modules，本地装在 tools/node_modules */
function loadQR() {
  const tries = ['qrcode', path.join(__dirname, 'tools', 'node_modules', 'qrcode')];
  for (const t of tries) { try { return require(t); } catch (e) { } }
  return null;
}

/* ===================== 静态文件服务 ===================== */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon'
};

const ACCESS_LOG = path.join(os.tmpdir(), 'monopoly-access.log');

const server = http.createServer((req, res) => {
  let urlPath;
  try {
    urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
  } catch (e) {
    res.writeHead(400); return res.end('bad request');
  }
  try {
    const ua = String(req.headers['user-agent'] || '-').replace(/[\r\n]/g, ' ').slice(0, 140);
    const ip = String(req.socket.remoteAddress || '').replace('::ffff:', '');
    fs.appendFileSync(ACCESS_LOG, `${new Date().toISOString()} ${ip} ${req.method} ${req.url} ${ua}\n`);
  } catch (e) { }
  if (urlPath === '/') urlPath = '/index.html';
  /* 扁平部署时源码和 index.html 同目录，别把服务端代码当静态文件发出去 */
  if (/\.(js|json|md|bat|log|gitignore)$/i.test(urlPath)) { res.writeHead(404); return res.end('404'); }
  if (urlPath === '/ping') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('pong ' + new Date().toISOString());
  }
  if (urlPath === '/lan-qr.png') {
    return ensureQR(req).then((buf) => {
      if (!buf) { res.writeHead(404); return res.end('no qr'); }
      res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'no-store' });
      res.end(buf);
    });
  }
  const filePath = path.normalize(path.join(PUBLIC_DIR, urlPath));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end('forbidden'); }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 not found');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': 'no-store'
    });
    res.end(data);
  });
});

/* ===================== 极简 WebSocket 服务端 ===================== */
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const conns = new Set();

function wsFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.allocUnsafe(2);
    head[1] = len;
  } else if (len < 65536) {
    head = Buffer.allocUnsafe(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.allocUnsafe(10);
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}

function wsSendRaw(conn, opcode, payload) {
  if (!conn.alive || conn.socket.destroyed) return;
  try { conn.socket.write(wsFrame(opcode, payload)); } catch (e) { /* ignore */ }
}

function send(conn, obj) {
  wsSendRaw(conn, 1, Buffer.from(JSON.stringify(obj), 'utf8'));
}

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  socket.setNoDelay(true);

  const conn = { socket, alive: true, roomCode: null, playerId: null, buf: Buffer.alloc(0), frag: null, fragOp: 0 };
  conns.add(conn);

  socket.on('data', (chunk) => {
    conn.buf = Buffer.concat([conn.buf, chunk]);
    drain(conn);
  });
  socket.on('close', () => closeConn(conn));
  socket.on('error', () => closeConn(conn));
});

function drain(conn) {
  while (true) {
    const b = conn.buf;
    if (b.length < 2) return;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) {
      if (b.length < 4) return;
      len = b.readUInt16BE(2); off = 4;
    } else if (len === 127) {
      if (b.length < 10) return;
      len = Number(b.readBigUInt64BE(2)); off = 10;
    }
    let maskKey = null;
    if (masked) {
      if (b.length < off + 4) return;
      maskKey = b.slice(off, off + 4);
      off += 4;
    }
    if (b.length < off + len) return;
    let payload = Buffer.from(b.slice(off, off + len));
    if (maskKey) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
    }
    conn.buf = b.slice(off + len);

    if (opcode === 0x8) { // close
      wsSendRaw(conn, 0x8, Buffer.alloc(0));
      try { conn.socket.end(); } catch (e) {}
      closeConn(conn);
      return;
    } else if (opcode === 0x9) { // ping
      wsSendRaw(conn, 0xA, payload);
    } else if (opcode === 0xA) { // pong
      // ignore
    } else if (opcode === 0x1 || opcode === 0x0) {
      if (opcode === 0x1) { conn.frag = payload; conn.fragOp = 1; }
      else if (conn.frag) { conn.frag = Buffer.concat([conn.frag, payload]); }
      if (fin && conn.frag) {
        const text = conn.frag.toString('utf8');
        conn.frag = null;
        onMessage(conn, text);
      }
    }
  }
}

function closeConn(conn) {
  if (!conn.alive) return;
  conn.alive = false;
  conns.delete(conn);
  const room = rooms.get(conn.roomCode);
  if (room) {
    const p = room.players.find(x => x.id === conn.playerId);
    if (p && !p.isBot) {
      p.connected = false;
      if (room.status === 'playing') {
        p.auto = true;
        if (room.hostId === p.id) {
          const next = room.players.find(x => !x.isBot && x.connected && x.id !== p.id);
          if (next) { room.hostId = next.id; pushLog(room, `${next.name} 成为新房主`, 'sys'); }
        }
        pushLog(room, `${p.name} 掉线，已自动托管`, 'sys');
        changed(room);
      } else {
        room.players = room.players.filter(x => x.id !== p.id);
        if (room.hostId === p.id) {
          const next = room.players.find(x => !x.isBot);
          room.hostId = next ? next.id : null;
        }
        if (!room.players.length) { rooms.delete(room.code); return; }
        changed(room);
      }
    }
  }
}

setInterval(() => {
  for (const conn of conns) {
    if (!conn.alive) continue;
    wsSendRaw(conn, 0x9, Buffer.alloc(0));
  }
}, 30000);

/* ===================== 游戏静态数据 ===================== */
const GROUPS = {
  brown:     { name: '棕色', color: '#8b5a2b' },
  lightblue: { name: '浅蓝', color: '#6ec6ea' },
  pink:      { name: '粉色', color: '#d94f9a' },
  orange:    { name: '橙色', color: '#f2913d' },
  red:       { name: '红色', color: '#e74c3c' },
  yellow:    { name: '黄色', color: '#e8c11c' },
  green:     { name: '绿色', color: '#27ae60' },
  darkblue:  { name: '深蓝', color: '#2f6fdf' }
};

// type: go | prop | rail | util | chance | chest | tax | jail | parking | gotojail
const TILES = [
  { t: 'go',    name: '起点',           note: '经过领 $200' },
  { t: 'prop',  name: '三亚',  group: 'brown',     price: 60,  house: 50,  rent: [2, 10, 30, 90, 160, 250] },
  { t: 'chest', name: '机会' },
  { t: 'prop',  name: '桂林',  group: 'brown',     price: 60,  house: 50,  rent: [4, 20, 60, 180, 320, 450] },
  { t: 'tax',   name: '所得税', amount: 200, note: '缴纳 $200' },
  { t: 'rail',  name: '广州东站', price: 200 },
  { t: 'prop',  name: '长沙',  group: 'lightblue', price: 100, house: 50,  rent: [6, 30, 90, 270, 400, 550] },
  { t: 'chance', name: '命运' },
  { t: 'prop',  name: '武汉',  group: 'lightblue', price: 100, house: 50,  rent: [6, 30, 90, 270, 400, 550] },
  { t: 'prop',  name: '南昌',  group: 'lightblue', price: 120, house: 50,  rent: [8, 40, 100, 300, 450, 600] },
  { t: 'jail',  name: '监狱', note: '仅探监' },
  { t: 'prop',  name: '成都',  group: 'pink',      price: 140, house: 100, rent: [10, 50, 150, 450, 625, 750] },
  { t: 'util',  name: '电力公司', price: 150 },
  { t: 'prop',  name: '重庆',  group: 'pink',      price: 140, house: 100, rent: [10, 50, 150, 450, 625, 750] },
  { t: 'prop',  name: '西安',  group: 'pink',      price: 160, house: 100, rent: [12, 60, 180, 500, 700, 900] },
  { t: 'rail',  name: '上海虹桥站', price: 200 },
  { t: 'prop',  name: '南京',  group: 'orange',    price: 180, house: 100, rent: [14, 70, 200, 550, 750, 950] },
  { t: 'chest', name: '机会' },
  { t: 'prop',  name: '杭州',  group: 'orange',    price: 180, house: 100, rent: [14, 70, 200, 550, 750, 950] },
  { t: 'prop',  name: '苏州',  group: 'orange',    price: 200, house: 100, rent: [16, 80, 220, 600, 800, 1000] },
  { t: 'parking', name: '免费停车', note: '休息一下' },
  { t: 'prop',  name: '青岛',  group: 'red',       price: 220, house: 150, rent: [18, 90, 250, 700, 875, 1050] },
  { t: 'chance', name: '命运' },
  { t: 'prop',  name: '天津',  group: 'red',       price: 220, house: 150, rent: [18, 90, 250, 700, 875, 1050] },
  { t: 'prop',  name: '大连',  group: 'red',       price: 240, house: 150, rent: [20, 100, 300, 750, 925, 1100] },
  { t: 'rail',  name: '北京南站', price: 200 },
  { t: 'prop',  name: '沈阳',  group: 'yellow',    price: 260, house: 150, rent: [22, 110, 330, 800, 975, 1150] },
  { t: 'prop',  name: '郑州',  group: 'yellow',    price: 260, house: 150, rent: [22, 110, 330, 800, 975, 1150] },
  { t: 'util',  name: '自来水公司', price: 150 },
  { t: 'prop',  name: '济南',  group: 'yellow',    price: 280, house: 150, rent: [24, 120, 360, 850, 1025, 1200] },
  { t: 'gotojail', name: '入狱', note: '直接进监狱' },
  { t: 'prop',  name: '昆明',  group: 'green',     price: 300, house: 200, rent: [26, 130, 390, 900, 1100, 1275] },
  { t: 'prop',  name: '福州',  group: 'green',     price: 300, house: 200, rent: [26, 130, 390, 900, 1100, 1275] },
  { t: 'chest', name: '机会' },
  { t: 'prop',  name: '南宁',  group: 'green',     price: 320, house: 200, rent: [28, 150, 450, 1000, 1200, 1400] },
  { t: 'rail',  name: '香港西九龙站', price: 200 },
  { t: 'chance', name: '命运' },
  { t: 'prop',  name: '台北',  group: 'darkblue',  price: 350, house: 200, rent: [35, 175, 500, 1100, 1300, 1500] },
  { t: 'tax',   name: '奢侈税', amount: 100, note: '缴纳 $100' },
  { t: 'prop',  name: '澳门',  group: 'darkblue',  price: 400, house: 200, rent: [50, 200, 600, 1400, 1700, 2000] }
];

const RAIL_RENT = [0, 25, 50, 100, 200];

const CARDS = {
  chance: [
    { text: '前进到「起点」，领取 $200', act: { type: 'moveTo', pos: 0, go: true } },
    { text: '前进到「台北」，若经过起点可领 $200', act: { type: 'moveTo', pos: 37, go: true } },
    { text: '前进到「成都」，若经过起点可领 $200', act: { type: 'moveTo', pos: 11, go: true } },
    { text: '前进到「上海虹桥站」，若经过起点可领 $200', act: { type: 'moveTo', pos: 15, go: true } },
    { text: '后退三格', act: { type: 'back', n: 3 } },
    { text: '违规经营，直接进监狱，不得经过起点', act: { type: 'goJail' } },
    { text: '银行分红，获得 $50', act: { type: 'money', amount: 50 } },
    { text: '获得「出狱许可证」一张，可保留备用', act: { type: 'jailCard' } },
    { text: '前进到最近的火车站', act: { type: 'nearestRail' } },
    { text: '马不停蹄，立刻再掷一次骰子', act: { type: 'extraRoll' } },
    { text: '房屋维修费：每栋房子 $25，每座旅馆 $100', act: { type: 'repair', house: 25, hotel: 100 } },
    { text: '交通违规罚款 $15', act: { type: 'money', amount: -15 } },
    { text: '前进到「苏州」，若经过起点可领 $200', act: { type: 'moveTo', pos: 19, go: true } },
    { text: '年度特别奖金，获得 $150', act: { type: 'money', amount: 150 } },
    { text: '医疗费用，支付 $100', act: { type: 'money', amount: -100 } },
    { text: '慈善捐款，支付 $50', act: { type: 'money', amount: -50 } }
  ],
  chest: [
    { text: '银行结算错误，获得 $200', act: { type: 'money', amount: 200 } },
    { text: '看医生，支付诊费 $50', act: { type: 'money', amount: -50 } },
    { text: '出售股票，获得 $50', act: { type: 'money', amount: 50 } },
    { text: '存款利息到账，获得 $25', act: { type: 'money', amount: 25 } },
    { text: '获得「出狱许可证」一张，可保留备用', act: { type: 'jailCard' } },
    { text: '被举报偷税，直接进监狱', act: { type: 'goJail' } },
    { text: '假期基金到期，获得 $100', act: { type: 'money', amount: 100 } },
    { text: '退税到账，获得 $20', act: { type: 'money', amount: 20 } },
    { text: '生日快乐！每位玩家送你 $10', act: { type: 'collectEach', amount: 10 } },
    { text: '人寿保险到期，获得 $100', act: { type: 'money', amount: 100 } },
    { text: '住院治疗，支付 $100', act: { type: 'money', amount: -100 } },
    { text: '缴纳学费，支付 $50', act: { type: 'money', amount: -50 } },
    { text: '咨询服务收入，获得 $25', act: { type: 'money', amount: 25 } },
    { text: '街道整修费：每栋房子 $40，每座旅馆 $115', act: { type: 'repair', house: 40, hotel: 115 } },
    { text: '选美比赛二等奖，获得 $10', act: { type: 'money', amount: 10 } },
    { text: '继承一笔遗产，获得 $100', act: { type: 'money', amount: 100 } }
  ]
};

const COLORS = ['#ef4444', '#3b82f6', '#22c55e', '#eab308', '#a855f7', '#f97316', '#06b6d4', '#ec4899', '#84cc16', '#94a3b8'];

function lanIPs() {
  const out = [];
  const nets = os.networkInterfaces();
  const score = (ip) => {
    if (ip.startsWith('192.168.137.')) return 100;          // Windows 移动热点
    if (/^172\.20\.10\./.test(ip)) return 98;               // iPhone 热点
    if (ip.startsWith('192.168.')) return 95;               // 安卓热点 / 家用路由
    if (ip.startsWith('10.')) return 70;
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return 60;
    return 10;
  };
  for (const name of Object.keys(nets)) {
    for (const n of nets[name] || []) {
      if (n.family !== 'IPv4' || n.internal) continue;
      if (n.address.startsWith('169.254.')) continue;
      out.push({ ip: n.address, name: name.replace(/^本地连接\*?\s*/, '虚拟网卡') });
    }
  }
  const VIRT = /(vmware|virtualbox|vethernet|hyper-?v|wsl|docker|vmnet|tap|tun|tailscale|zerotier)/i;
  const rank = (o) => score(o.ip) - (VIRT.test(o.name) ? 60 : 0);
  out.sort((a, b) => rank(b) - rank(a));  return out;
}

/* ===================== 房间与游戏状态 ===================== */
const rooms = new Map();

function genCode() {
  let code;
  do { code = String(Math.floor(1000 + Math.random() * 9000)); } while (rooms.has(code));
  return code;
}

function clamp(n, a, b) { n = Number(n); if (!isFinite(n)) return a; return Math.max(a, Math.min(b, Math.round(n))); }

function sanitizeName(s) {
  return String(s == null ? '' : s).replace(/[<>&"']/g, '').replace(/\s+/g, ' ').trim().slice(0, 10);
}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

let pidSeq = 0;

function makeRoom(opts) {
  return {
    code: genCode(),
    hostId: null,
    status: 'lobby',
    settings: {
      maxPlayers: clamp(opts.maxPlayers || 6, 2, 10),
      startCash: clamp(opts.startCash || 1500, 500, 5000)
    },
    players: [],
    board: TILES.map(() => ({ owner: null, houses: 0, mortgaged: false })),
    turn: 0, round: 1,
    dice: null, diceSeq: 0,
    cardSeq: 0, lastCard: null,
    phase: 'roll', canRoll: true, pendingBuy: null, extraRoll: false,
    log: [], chat: [],
    decks: { chance: [], chest: [] },
    winner: null, seq: 0, timer: null
  };
}

function addPlayer(room, name, isBot) {
  const p = {
    id: 'p' + (++pidSeq),
    token: crypto.randomBytes(9).toString('hex'),
    name: sanitizeName(name) || ('玩家' + (room.players.length + 1)),
    color: COLORS[room.players.length % COLORS.length],
    pos: 0,
    cash: room.settings.startCash,
    inJail: false, jailTurns: 0, jailCards: 0,
    bankrupt: false,
    connected: !isBot,
    isBot: !!isBot,
    auto: false,
    doubles: 0
  };
  room.players.push(p);
  return p;
}

function current(room) {
  return room.players[room.turn] || null;
}
function byId(room, id) {
  return room.players.find(p => p.id === id) || null;
}
function pushLog(room, text, cls) {
  room.log.push({ text, cls: cls || '', t: Date.now() });
  if (room.log.length > 400) room.log.shift();
}

function publicState(room) {
  return {
    code: room.code,
    status: room.status,
    hostId: room.hostId,
    settings: room.settings,
    players: room.players.map(p => ({
      id: p.id, name: p.name, color: p.color, pos: p.pos, cash: p.cash,
      inJail: p.inJail, jailTurns: p.jailTurns, jailCards: p.jailCards,
      bankrupt: p.bankrupt, connected: p.connected, isBot: p.isBot, auto: p.auto
    })),
    board: room.board,
    turn: room.turn, round: room.round,
    dice: room.dice, diceSeq: room.diceSeq,
    phase: room.phase, canRoll: room.canRoll, pendingBuy: room.pendingBuy,
    lastCard: room.lastCard,
    log: room.log.slice(-60),
    chat: room.chat.slice(-40),
    winner: room.winner,
    groups: GROUPS
  };
}

function broadcast(room) {
  const payload = { t: 'state', game: publicState(room), seq: room.seq };
  for (const conn of conns) {
    if (conn.alive && conn.roomCode === room.code) send(conn, payload);
  }
}

/* ===================== 引擎：基础动作 ===================== */
function advance(room, p, steps) {
  let np = p.pos + steps;
  let passedGo = false;
  while (np >= 40) { np -= 40; passedGo = true; }
  while (np < 0) { np += 40; passedGo = true; }
  p.pos = np;
  if (passedGo) {
    p.cash += 200;
    pushLog(room, `${p.name} 经过起点，领取 $200`, 'money');
  }
  return passedGo;
}

function ownedGroup(room, p, group) {
  const list = [];
  TILES.forEach((t, i) => { if (t.group === group) list.push(i); });
  return list;
}

function ownsGroup(room, p, group) {
  const list = ownedGroup(room, p, group);
  return list.length > 0 && list.every(i => room.board[i].owner === p.id);
}

function groupTileCount(room, ownerId, group) {
  return TILES.reduce((n, t, i) => (t.group === group && room.board[i].owner === ownerId ? n + 1 : n), 0);
}

function countTileType(room, ownerId, type) {
  return TILES.reduce((n, t, i) => (t.t === type && room.board[i].owner === ownerId ? n + 1 : n), 0);
}

function calcRent(room, i, diceSum) {
  const t = TILES[i], b = room.board[i];
  if (!b.owner || b.mortgaged) return 0;
  if (t.t === 'prop') {
    if (b.houses > 0) return t.rent[Math.min(b.houses, 5)];
    return ownsGroup(room, byId(room, b.owner), t.group) ? t.rent[0] * 2 : t.rent[0];
  }
  if (t.t === 'rail') {
    const n = countTileType(room, b.owner, 'rail');
    return RAIL_RENT[Math.max(1, Math.min(4, n))];
  }
  if (t.t === 'util') {
    const n = countTileType(room, b.owner, 'util');
    return (diceSum || 7) * (n >= 2 ? 10 : 4);
  }
  return 0;
}

function sellableValue(room, p) {
  let v = p.cash;
  room.board.forEach((b, i) => {
    if (b.owner !== p.id) return;
    v += b.houses * Math.floor((TILES[i].house || 0) / 2);
    if (!b.mortgaged) v += Math.floor((TILES[i].price || 0) / 2);
  });
  return v;
}

// 现金不足时自动变卖房产（先卖房，再抵押）
function liquidate(room, p, need) {
  if (p.cash >= need) return true;
  const owned = [];
  room.board.forEach((b, i) => { if (b.owner === p.id) owned.push({ b, i }); });

  for (const { b, i } of owned) {
    while (b.houses > 0 && p.cash < need) {
      b.houses--;
      const gain = Math.floor((TILES[i].house || 0) / 2);
      p.cash += gain;
      pushLog(room, `${p.name} 资金不足，拆除 ${TILES[i].name} 的房屋，回收 $${gain}`, 'sys');
    }
  }
  const sorted = owned.slice().sort((x, y) => (TILES[y.i].price || 0) - (TILES[x.i].price || 0));
  for (const { b, i } of sorted) {
    if (p.cash >= need) break;
    if (b.mortgaged || b.houses > 0) continue;
    b.mortgaged = true;
    const gain = Math.floor((TILES[i].price || 0) / 2);
    p.cash += gain;
    pushLog(room, `${p.name} 资金不足，抵押 ${TILES[i].name}，获得 $${gain}`, 'sys');
  }
  return p.cash >= need;
}

function bankruptcy(room, p, creditorId) {
  p.bankrupt = true;
  const creditor = creditorId ? byId(room, creditorId) : null;
  room.board.forEach((b, i) => {
    if (b.owner !== p.id) return;
    b.houses = 0;
    if (creditor) { b.owner = creditor.id; }
    else { b.owner = null; b.mortgaged = false; }
  });
  if (creditor && p.cash > 0) creditor.cash += p.cash;
  pushLog(room, `${p.name} 破产出局${creditor ? '，全部资产归 ' + creditor.name : ''}`, 'bad');
  p.cash = 0;
  checkWin(room);
}

function pay(room, p, amount, creditorId) {
  if (amount <= 0) return true;
  if (p.cash < amount) liquidate(room, p, amount);
  if (p.cash < amount) { bankruptcy(room, p, creditorId); return false; }
  p.cash -= amount;
  if (creditorId) {
    const c = byId(room, creditorId);
    if (c && !c.bankrupt) c.cash += amount;
  }
  return true;
}

function checkWin(room) {
  const alive = room.players.filter(p => !p.bankrupt);
  if (alive.length <= 1 && room.players.length > 1) {
    room.status = 'ended';
    room.winner = alive[0] ? alive[0].id : null;
    if (alive[0]) pushLog(room, `🏆 ${alive[0].name} 赢得了本局游戏！`, 'win');
  }
}

function sendToJail(room, p) {
  p.pos = 10;
  p.inJail = true;
  p.jailTurns = 0;
  p.doubles = 0;
  pushLog(room, `${p.name} 被送进监狱`, 'bad');
}

/* ===================== 引擎：落点结算 ===================== */
function landOn(room, p, diceSum, depth) {
  depth = depth || 0;
  if (p.bankrupt) return;
  const i = p.pos, t = TILES[i], b = room.board[i];

  switch (t.t) {
    case 'go':
      pushLog(room, `${p.name} 停在起点`, 'sys');
      break;
    case 'parking':
      pushLog(room, `${p.name} 在免费停车场休息`, 'sys');
      break;
    case 'jail':
      pushLog(room, `${p.name} 只是探监，安全无事`, 'sys');
      break;
    case 'tax':
      pushLog(room, `${p.name} 缴纳${t.name} $${t.amount}`, 'money');
      pay(room, p, t.amount, null);
      break;
    case 'gotojail':
      sendToJail(room, p);
      room.canRoll = false;
      break;
    case 'chance':
    case 'chest':
      drawCard(room, p, t.t, depth);
      break;
    case 'prop':
    case 'rail':
    case 'util': {
      if (b.owner === null) {
        if (p.cash >= t.price) {
          room.pendingBuy = i;
          pushLog(room, `${p.name} 抵达 ${t.name}（$${t.price}），可以购买`, 'sys');
        } else {
          pushLog(room, `${p.name} 抵达 ${t.name}，现金不足无法购买`, 'sys');
        }
      } else if (b.owner === p.id) {
        pushLog(room, `${p.name} 回到自己的 ${t.name}`, 'sys');
      } else if (b.mortgaged) {
        pushLog(room, `${t.name} 已被抵押，免收租金`, 'sys');
      } else {
        const owner = byId(room, b.owner);
        const rent = calcRent(room, i, diceSum);
        pushLog(room, `${p.name} 向 ${owner.name} 支付 ${t.name} 租金 $${rent}`, 'money');
        pay(room, p, rent, owner.id);
      }
      break;
    }
  }
}

function drawCard(room, p, deckName, depth) {
  let deck = room.decks[deckName];
  if (!deck || deck.length === 0) {
    deck = shuffle(CARDS[deckName].map((_, idx) => idx));
    room.decks[deckName] = deck;
  }
  const cardIdx = deck.shift();
  deck.push(cardIdx);
  const card = CARDS[deckName][cardIdx];
  room.lastCard = { deck: deckName, text: card.text, seq: ++room.cardSeq };
  pushLog(room, `${p.name} 抽到「${deckName === 'chance' ? '命运' : '机会'}」：${card.text}`, 'ev');
  applyCard(room, p, card, depth || 0);
}

function applyCard(room, p, card, depth) {
  const a = card.act;
  if (p.bankrupt) return;
  switch (a.type) {
    case 'money':
      if (a.amount >= 0) {
        p.cash += a.amount;
        pushLog(room, `${p.name} 获得 $${a.amount}`, 'money');
      } else {
        pay(room, p, -a.amount, null);
      }
      break;
    case 'moveTo': {
      const steps = (a.pos - p.pos + 40) % 40;
      if (steps > 0) advance(room, p, steps);
      else p.cash += 200;
      if (depth < 3) landOn(room, p, 0, depth + 1);
      break;
    }
    case 'back': {
      p.pos = (p.pos - a.n + 40) % 40;
      pushLog(room, `${p.name} 后退 ${a.n} 格`, 'sys');
      if (depth < 3) landOn(room, p, 0, depth + 1);
      break;
    }
    case 'goJail':
      sendToJail(room, p);
      room.canRoll = false;
      break;
    case 'jailCard':
      p.jailCards++;
      pushLog(room, `${p.name} 获得一张出狱许可证`, 'sys');
      break;
    case 'repair': {
      let houses = 0, hotels = 0;
      room.board.forEach((b, i) => {
        if (b.owner !== p.id) return;
        if (b.houses >= 5) hotels++;
        else houses += b.houses;
      });
      const total = houses * a.house + hotels * a.hotel;
      if (total > 0) {
        pushLog(room, `${p.name} 支付维修费：${houses} 栋房屋 + ${hotels} 座旅馆 = $${total}`, 'money');
        pay(room, p, total, null);
      } else {
        pushLog(room, `${p.name} 没有房产，无需支付维修费`, 'sys');
      }
      break;
    }
    case 'collectEach': {
      let got = 0;
      room.players.forEach(o => {
        if (o.id === p.id || o.bankrupt) return;
        if (pay(room, o, a.amount, p.id)) got += a.amount;
        else got += 0;
      });
      pushLog(room, `${p.name} 共收到 $${got}`, 'money');
      break;
    }
    case 'nearestRail': {
      for (let k = 1; k <= 40; k++) {
        const j = (p.pos + k) % 40;
        if (TILES[j].t === 'rail') {
          advance(room, p, k);
          if (depth < 3) landOn(room, p, 0, depth + 1);
          break;
        }
      }
      break;
    }
    case 'extraRoll':
      room.extraRoll = true;
      pushLog(room, `${p.name} 可以再掷一次骰子`, 'sys');
      break;
  }
}

/* ===================== 引擎：回合流程 ===================== */
function beginTurn(room) {
  const p = current(room);
  if (!p) return;
  p.doubles = 0;
  room.phase = 'roll';
  room.canRoll = true;
  room.pendingBuy = null;
  room.dice = null;
  room.extraRoll = false;
  pushLog(room, `—— 轮到 ${p.name} ——`, 'turn');
  changed(room);
}

function nextTurn(room) {
  if (room.status !== 'playing') return;
  const oldIdx = room.turn;
  let guard = 0;
  do {
    room.turn = (room.turn + 1) % room.players.length;
    guard++;
    if (room.turn <= oldIdx) room.round++;
  } while (room.players[room.turn].bankrupt && guard < 200);
  beginTurn(room);
}

function postAction(room) {
  if (room.status !== 'playing') { changed(room); return; }
  checkWin(room);
  if (room.status !== 'playing') { changed(room); return; }
  const p = current(room);
  if (!p || p.bankrupt) { nextTurn(room); return; }
  changed(room);
}

function changed(room) {
  room.seq++;
  broadcast(room);
  scheduleAuto(room);
}

/* ===================== 引擎：玩家操作 ===================== */
function requireTurn(room, playerId) {
  const p = current(room);
  if (!p) throw new Error('游戏未开始');
  if (p.id !== playerId) throw new Error('还没轮到你');
  if (room.status !== 'playing') throw new Error('游戏不在进行中');
  return p;
}

function doRoll(room, playerId) {
  const p = requireTurn(room, playerId);
  const canRoll = room.phase === 'roll' || (room.phase === 'action' && room.canRoll);
  if (!canRoll) throw new Error('现在不能掷骰子');
  if (room.pendingBuy !== null) throw new Error('请先决定是否购买当前地产');

  const d1 = 1 + Math.floor(Math.random() * 6);
  const d2 = 1 + Math.floor(Math.random() * 6);
  const sum = d1 + d2;
  const dbl = d1 === d2;
  room.dice = [d1, d2];
  room.diceSeq++;
  room.pendingBuy = null;
  room.canRoll = false;

  pushLog(room, `${p.name} 掷出 ${d1} + ${d2} = ${sum}${dbl ? '（双数）' : ''}`, 'dice');

  if (p.inJail) {
    if (dbl) {
      p.inJail = false; p.jailTurns = 0;
      pushLog(room, `${p.name} 掷出双数，走出监狱`, 'sys');
      advance(room, p, sum);
      room.phase = 'action';
      landOn(room, p, sum, 0);
    } else {
      p.jailTurns++;
      if (p.jailTurns >= 3) {
        pushLog(room, `${p.name} 三次未掷出双数，缴纳 $50 保释金`, 'money');
        const ok = pay(room, p, 50, null);
        if (ok && !p.bankrupt) {
          p.inJail = false; p.jailTurns = 0;
          advance(room, p, sum);
          room.phase = 'action';
          landOn(room, p, sum, 0);
        }
      } else {
        pushLog(room, `${p.name} 未掷出双数，继续待在监狱`, 'sys');
        room.phase = 'end';
      }
    }
    postAction(room);
    return;
  }

  if (dbl) p.doubles++;
  if (p.doubles >= 3) {
    pushLog(room, `${p.name} 连续三次双数，被警察带走！`, 'bad');
    sendToJail(room, p);
    room.phase = 'end';
    postAction(room);
    return;
  }

  advance(room, p, sum);
  landOn(room, p, sum, 0);

  if (p.bankrupt) { room.phase = 'end'; postAction(room); return; }

  room.phase = 'action';
  if (dbl || room.extraRoll) {
    room.canRoll = true;
    room.extraRoll = false;
    pushLog(room, `${p.name} 可以再掷一次骰子`, 'sys');
  }
  postAction(room);
}

function doBuy(room, playerId) {
  const p = requireTurn(room, playerId);
  if (room.pendingBuy === null) throw new Error('当前没有可购买的地产');
  const i = room.pendingBuy, t = TILES[i];
  if (p.cash < t.price) throw new Error('现金不足');
  p.cash -= t.price;
  room.board[i].owner = p.id;
  room.board[i].mortgaged = false;
  room.pendingBuy = null;
  pushLog(room, `${p.name} 以 $${t.price} 买下 ${t.name}`, 'buy');
  postAction(room);
}

function doDecline(room, playerId) {
  const p = requireTurn(room, playerId);
  if (room.pendingBuy === null) throw new Error('当前没有待决定的地产');
  const t = TILES[room.pendingBuy];
  pushLog(room, `${p.name} 放弃购买 ${t.name}`, 'sys');
  room.pendingBuy = null;
  postAction(room);
}

function doEnd(room, playerId) {
  const p = requireTurn(room, playerId);
  if (room.pendingBuy !== null) throw new Error('请先决定是否购买当前地产');
  pushLog(room, `${p.name} 结束回合`, 'sys');
  room.phase = 'end';
  nextTurn(room);
}

function doJailPay(room, playerId) {
  const p = requireTurn(room, playerId);
  if (!p.inJail) throw new Error('你不在监狱中');
  if (p.cash < 50) throw new Error('现金不足，无法缴纳保释金');
  p.cash -= 50;
  p.inJail = false;
  p.jailTurns = 0;
  room.phase = 'roll';
  pushLog(room, `${p.name} 缴纳 $50 保释金，走出监狱`, 'money');
  postAction(room);
}

function doUseCard(room, playerId) {
  const p = requireTurn(room, playerId);
  if (!p.inJail) throw new Error('你不在监狱中');
  if (p.jailCards <= 0) throw new Error('没有出狱许可证');
  p.jailCards--;
  p.inJail = false;
  p.jailTurns = 0;
  room.phase = 'roll';
  pushLog(room, `${p.name} 使用出狱许可证，走出监狱`, 'sys');
  postAction(room);
}

function groupList(group) {
  const arr = [];
  TILES.forEach((t, i) => { if (t.group === group) arr.push(i); });
  return arr;
}

function doBuild(room, playerId, i) {
  const p = requireTurn(room, playerId);
  const t = TILES[i];
  if (t.t !== 'prop') throw new Error('该地产不能建房');
  const b = room.board[i];
  if (b.owner !== p.id) throw new Error('这不是你的地产');
  if (!ownsGroup(room, p, t.group)) throw new Error('需要集齐整组地产才能建房');
  const group = groupList(t.group);
  if (group.some(k => room.board[k].mortgaged)) throw new Error('本组有地产被抵押，无法建房');
  if (b.houses >= 5) throw new Error('该地产已建成旅馆');
  const minH = Math.min(...group.map(k => room.board[k].houses));
  if (b.houses > minH) throw new Error('必须平均建造：先补齐本组房屋较少的地区');
  if (p.cash < t.house) throw new Error('现金不足');
  p.cash -= t.house;
  b.houses++;
  pushLog(room, `${p.name} 在 ${t.name} ${b.houses === 5 ? '建成旅馆' : '建造第 ' + b.houses + ' 栋房屋'}，花费 $${t.house}`, 'build');
  postAction(room);
}

function doSellHouse(room, playerId, i) {
  const p = requireTurn(room, playerId);
  const t = TILES[i], b = room.board[i];
  if (b.owner !== p.id) throw new Error('这不是你的地产');
  if (b.houses <= 0) throw new Error('没有房屋可拆');
  const group = groupList(t.group);
  const maxH = Math.max(...group.map(k => room.board[k].houses));
  if (b.houses < maxH) throw new Error('必须平均拆除：先拆本组房屋较多的地区');
  b.houses--;
  const gain = Math.floor(t.house / 2);
  p.cash += gain;
  pushLog(room, `${p.name} 拆除 ${t.name} 的房屋，回收 $${gain}`, 'sys');
  postAction(room);
}

function doMortgage(room, playerId, i) {
  const p = requireTurn(room, playerId);
  const t = TILES[i], b = room.board[i];
  if (b.owner !== p.id) throw new Error('这不是你的地产');
  if (b.mortgaged) throw new Error('该地产已抵押');
  if (b.houses > 0) throw new Error('请先拆除该地产上的房屋');
  if (t.group) {
    const group = groupList(t.group);
    if (group.some(k => room.board[k].houses > 0)) throw new Error('请先拆除本组所有房屋');
  }
  b.mortgaged = true;
  const gain = Math.floor(t.price / 2);
  p.cash += gain;
  pushLog(room, `${p.name} 抵押 ${t.name}，获得 $${gain}`, 'sys');
  postAction(room);
}

function doUnmortgage(room, playerId, i) {
  const p = requireTurn(room, playerId);
  const t = TILES[i], b = room.board[i];
  if (b.owner !== p.id) throw new Error('这不是你的地产');
  if (!b.mortgaged) throw new Error('该地产未抵押');
  const cost = Math.ceil((t.price / 2) * 1.1);
  if (p.cash < cost) throw new Error('现金不足，赎回需要 $' + cost);
  p.cash -= cost;
  b.mortgaged = false;
  pushLog(room, `${p.name} 赎回 ${t.name}，支付 $${cost}`, 'money');
  postAction(room);
}

/* ===================== 机器人 / 托管 ===================== */
function botWantsBuy(room, p, i) {
  const t = TILES[i];
  if (p.cash < t.price) return false;
  if (t.group) {
    const group = groupList(t.group);
    const completes = group.every(k => k === i || room.board[k].owner === p.id);
    if (completes) return p.cash - t.price >= 0;
  }
  const reserve = t.price >= 250 ? 60 : 120;
  return p.cash - t.price >= reserve;
}

function botBuild(room, p) {
  let guard = 0;
  while (guard++ < 40) {
    let best = null;
    for (let i = 0; i < TILES.length; i++) {
      const t = TILES[i], b = room.board[i];
      if (t.t !== 'prop' || b.owner !== p.id) continue;
      if (p.cash - t.house < 300) continue;
      const group = groupList(t.group);
      if (!group.every(k => room.board[k].owner === p.id)) continue;
      if (group.some(k => room.board[k].mortgaged)) continue;
      if (b.houses >= 5) continue;
      const minH = Math.min(...group.map(k => room.board[k].houses));
      if (b.houses > minH) continue;
      if (!best || t.house < best.cost) best = { i, cost: t.house };
    }
    if (!best) break;
    try { doBuild(room, p.id, best.i); } catch (e) { break; }
    if (p.cash < 400) break;
  }
}

function scheduleAuto(room) {
  if (room.timer) { clearTimeout(room.timer); room.timer = null; }
  if (room.status !== 'playing') return;
  const p = current(room);
  if (!p || (!p.isBot && !p.auto)) return;
  const t = room.turn, seq = room.seq;
  room.timer = setTimeout(() => {
    room.timer = null;
    if (room.status !== 'playing' || room.turn !== t || room.seq !== seq) return;
    botStep(room);
  }, 850);
}

function botStep(room) {
  const p = current(room);
  if (!p || room.status !== 'playing') return;
  try {
    if (room.pendingBuy !== null) {
      if (botWantsBuy(room, p, room.pendingBuy)) doBuy(room, p.id);
      else doDecline(room, p.id);
      return;
    }
    if (p.inJail) {
      if (p.jailCards > 0) { doUseCard(room, p.id); return; }
      if (p.cash > 400) { doJailPay(room, p.id); return; }
    }
    if (room.phase === 'roll' || (room.phase === 'action' && room.canRoll)) {
      doRoll(room, p.id);
      return;
    }
    if (room.phase === 'action') {
      botBuild(room, p);
      doEnd(room, p.id);
      return;
    }
    if (room.phase === 'end') { nextTurn(room); return; }
  } catch (e) {
    try { if (room.pendingBuy !== null) doDecline(room, p.id); else if (room.phase === 'action' || room.phase === 'roll') doEnd(room, p.id); } catch (e2) { /* ignore */ }
  }
}

/* ===================== 开始游戏 ===================== */
function startGame(room) {
  if (room.status !== 'lobby') throw new Error('游戏已经开始');
  if (room.players.length < 2) throw new Error('至少需要 2 名玩家');
  room.status = 'playing';
  room.turn = 0;
  room.round = 1;
  room.board = TILES.map(() => ({ owner: null, houses: 0, mortgaged: false }));
  room.decks = {
    chance: shuffle(CARDS.chance.map((_, i) => i)),
    chest: shuffle(CARDS.chest.map((_, i) => i))
  };
  room.log = [];
  room.lastCard = null;
  room.winner = null;
  room.dice = null;
  room.players.forEach(p => {
    p.pos = 0;
    p.cash = room.settings.startCash;
    p.inJail = false;
    p.jailTurns = 0;
    p.jailCards = 0;
    p.bankrupt = false;
    p.doubles = 0;
    p.auto = p.isBot;
  });
  pushLog(room, '游戏开始！祝各位好运 🎲', 'turn');
  beginTurn(room);
}

/* ===================== 消息处理 ===================== */
function onMessage(conn, raw) {
  let msg;
  try { msg = JSON.parse(raw); } catch (e) { return; }
  if (!msg || typeof msg.t !== 'string') return;
  const room = rooms.get(conn.roomCode);

  try {
    const ACTION_TYPES = ['roll', 'buy', 'decline', 'end', 'jailPay', 'jailCard', 'build', 'sellHouse', 'mortgage', 'unmortgage'];
    if (ACTION_TYPES.indexOf(msg.t) >= 0) {
      if (!room) throw new Error('不在房间中');
      if (msg.i != null && (!Number.isInteger(msg.i) || msg.i < 0 || msg.i > 39)) throw new Error('无效的位置');
    }
    switch (msg.t) {
      case 'create': {
        const r = makeRoom({ maxPlayers: msg.maxPlayers, startCash: msg.startCash });
        const p = addPlayer(r, msg.name, false);
        r.hostId = p.id;
        rooms.set(r.code, r);
        conn.roomCode = r.code;
        conn.playerId = p.id;
        pushLog(r, `${p.name} 创建了房间`, 'sys');
        send(conn, { t: 'joined', playerId: p.id, token: p.token, tiles: TILES, groups: GROUPS, lan: lanIPs() });
        changed(r);
        break;
      }
      case 'join': {
        const code = String(msg.code || '').trim();
        const r = rooms.get(code);
        if (!r) throw new Error('房间不存在，请检查房号');
        if (r.status !== 'lobby') throw new Error('该房间游戏已开始');
        if (r.players.length >= r.settings.maxPlayers) throw new Error('房间已满');
        const p = addPlayer(r, msg.name, false);
        conn.roomCode = r.code;
        conn.playerId = p.id;
        pushLog(r, `${p.name} 加入了房间`, 'sys');
        send(conn, { t: 'joined', playerId: p.id, token: p.token, tiles: TILES, groups: GROUPS, lan: lanIPs() });
        changed(r);
        break;
      }
      case 'rejoin': {
        const r = rooms.get(String(msg.code || '').trim());
        if (!r) throw new Error('房间已关闭');
        const p = r.players.find(x => x.token === msg.token);
        if (!p) throw new Error('身份已失效');
        conn.roomCode = r.code;
        conn.playerId = p.id;
        p.connected = true;
        p.auto = false;
        send(conn, { t: 'joined', playerId: p.id, token: p.token, tiles: TILES, groups: GROUPS, lan: lanIPs() });
        if (r.status === 'playing') pushLog(r, `${p.name} 重新连接`, 'sys');
        changed(r);
        break;
      }
      case 'addBot': {
        if (!room) throw new Error('不在房间中');
        if (room.hostId !== conn.playerId) throw new Error('只有房主可以添加机器人');
        if (room.status !== 'lobby') throw new Error('游戏已开始');
        if (room.players.length >= room.settings.maxPlayers) throw new Error('房间已满');
        const b = addPlayer(room, '机器人' + (room.players.filter(x => x.isBot).length + 1), true);
        b.name = b.name.slice(0, 10);
        pushLog(room, `${b.name} 加入房间`, 'sys');
        changed(room);
        break;
      }
      case 'kick': {
        if (!room) throw new Error('不在房间中');
        if (room.hostId !== conn.playerId) throw new Error('只有房主可以移除玩家');
        if (room.status !== 'lobby') throw new Error('游戏已开始');
        const target = byId(room, msg.id);
        if (!target || target.id === room.hostId) throw new Error('无法移除');
        room.players = room.players.filter(x => x.id !== target.id);
        pushLog(room, `${target.name} 被房主移出房间`, 'sys');
        for (const c of conns) {
          if (c.playerId === target.id) { c.roomCode = null; c.playerId = null; send(c, { t: 'kicked' }); }
        }
        changed(room);
        break;
      }
      case 'settings': {
        if (!room) throw new Error('不在房间中');
        if (room.hostId !== conn.playerId) throw new Error('只有房主可以修改设置');
        if (room.status !== 'lobby') throw new Error('游戏已开始');
        if (msg.maxPlayers != null) room.settings.maxPlayers = clamp(msg.maxPlayers, 2, 10);
        if (msg.startCash != null) room.settings.startCash = clamp(msg.startCash, 500, 5000);
        if (room.players.length > room.settings.maxPlayers) throw new Error('人数上限不能小于当前人数');
        changed(room);
        break;
      }
      case 'start': {
        if (!room) throw new Error('不在房间中');
        if (room.hostId !== conn.playerId) throw new Error('只有房主可以开始游戏');
        startGame(room);
        break;
      }
      case 'roll': doRoll(room, conn.playerId); break;
      case 'buy': doBuy(room, conn.playerId); break;
      case 'decline': doDecline(room, conn.playerId); break;
      case 'end': doEnd(room, conn.playerId); break;
      case 'jailPay': doJailPay(room, conn.playerId); break;
      case 'jailCard': doUseCard(room, conn.playerId); break;
      case 'build': doBuild(room, conn.playerId, msg.i); break;
      case 'sellHouse': doSellHouse(room, conn.playerId, msg.i); break;
      case 'mortgage': doMortgage(room, conn.playerId, msg.i); break;
      case 'unmortgage': doUnmortgage(room, conn.playerId, msg.i); break;
      case 'auto': {
        if (!room) throw new Error('不在房间中');
        const p = byId(room, conn.playerId);
        if (!p) throw new Error('玩家不存在');
        p.auto = !!msg.value;
        pushLog(room, `${p.name} ${p.auto ? '开启' : '关闭'}托管`, 'sys');
        changed(room);
        break;
      }
      case 'restart': {
        if (!room) throw new Error('不在房间中');
        if (room.hostId !== conn.playerId) throw new Error('只有房主可以重开');
        room.status = 'lobby';
        room.winner = null;
        room.log = [];
        room.players.forEach(p => { p.pos = 0; p.cash = room.settings.startCash; p.bankrupt = false; p.auto = p.isBot; });
        pushLog(room, '房主准备再来一局', 'sys');
        changed(room);
        break;
      }
      case 'chat': {
        if (!room) throw new Error('不在房间中');
        const p = byId(room, conn.playerId);
        if (!p) throw new Error('玩家不存在');
        const text = String(msg.text || '').slice(0, 80).replace(/[<>]/g, '');
        if (!text.trim()) throw new Error('内容为空');
        room.chat.push({ name: p.name, color: p.color, text: text.trim(), t: Date.now() });
        if (room.chat.length > 100) room.chat.shift();
        changed(room);
        break;
      }
      case 'leave': {
        if (!room) throw new Error('不在房间中');
        const p = byId(room, conn.playerId);
        conn.roomCode = null;
        conn.playerId = null;
        if (p) {
          if (room.status === 'lobby') {
            room.players = room.players.filter(x => x.id !== p.id);
            if (room.hostId === p.id) {
              const next = room.players.find(x => !x.isBot);
              room.hostId = next ? next.id : null;
            }
            if (!room.players.length) { rooms.delete(room.code); }
            else changed(room);
          } else {
            p.auto = true;
            if (room.hostId === p.id) {
              const next = room.players.find(x => !x.isBot && x.connected && x.id !== p.id);
              if (next) { room.hostId = next.id; pushLog(room, `${next.name} 成为新房主`, 'sys'); }
            }
            pushLog(room, `${p.name} 离开了房间，进入托管`, 'sys');
            changed(room);
          }
        }
        send(conn, { t: 'left' });
        break;
      }
      default:
        break;
    }
  } catch (e) {
    send(conn, { t: 'error', msg: e && e.message ? e.message : '操作失败' });
  }
}

/* 扫码图：云端就用公网域名，本地就用局域网 IP，换网络（比如切到手机热点）自动跟着变 */
let qrBuf = null, qrUrl = '', qrTask = null, qrTaskUrl = '';
const PRIVATE_HOST = /^(localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[?::1)/i;

function qrTargetUrl(req) {
  try {
    if (req && req.headers) {
      const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
      const hostOnly = rawHost.split(':')[0];
      if (rawHost && hostOnly && !PRIVATE_HOST.test(hostOnly)) {
        const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim() || 'http';
        return proto + '://' + rawHost + '/';
      }
    }
  } catch (e) { }
  const ips = lanIPs();
  if (!ips.length) return '';
  const host = PORT === 80 ? ips[0].ip : ips[0].ip + ':' + PORT;
  return 'http://' + host + '/';
}

function ensureQR(req) {
  const url = qrTargetUrl(req);
  if (!url) return Promise.resolve(null);
  if (qrUrl === url && qrBuf) return Promise.resolve(qrBuf);
  if (qrTask && qrTaskUrl === url) return qrTask;
  const QR = loadQR();
  if (!QR) return Promise.resolve(qrBuf);
  qrTaskUrl = url;
  qrTask = new Promise((resolve) => {
    QR.toBuffer(url, { width: 460, margin: 1, errorCorrectionLevel: 'M' }).then((buf) => {
      qrBuf = buf; qrUrl = url; qrTask = null;
      try { fs.writeFileSync(path.join(PUBLIC_DIR, 'lan-qr.png'), buf); } catch (e) { }
      console.log('  扫码图已更新： ' + url);
      resolve(buf);
    }).catch(() => { qrTask = null; resolve(qrBuf); });
  });
  return qrTask;
}

function makeLanQR() { ensureQR().catch(() => { }); }

/* ===================== 启动 ===================== */
if (require.main === module) {
  server.listen(PORT, '0.0.0.0', () => {
    const ips = lanIPs();
    makeLanQR();
    console.log('');
    console.log('  ╔══════════════════════════════════════════╗');
    console.log('  ║        经典大富翁 · 联机服务器           ║');
    console.log('  ╚══════════════════════════════════════════╝');
    console.log('');
    console.log('  本机打开：   http://localhost:' + PORT);
    ips.forEach(o => console.log('  局域网联机： http://' + o.ip + ':' + PORT + '   [' + o.name + ']'));
    console.log('');
    console.log('  同一 WiFi 下的朋友用局域网地址加入房间即可。');
    console.log('  按 Ctrl+C 停止服务器。');
    console.log('');
    console.log('  提示：校园网、公司网、酒店网常开「客户端隔离」，同一个 WiFi 也互相连不上。');
    console.log('        最稳的做法是用手机开热点，电脑连热点，其他人也连这个热点。');
    console.log('');

    let lastLanSig = JSON.stringify(lanIPs());
    setInterval(() => {
      const now = lanIPs();
      const sig = JSON.stringify(now);
      if (sig === lastLanSig) return;
      lastLanSig = sig;
      console.log('  网络变化，新地址： ' + (qrTargetUrl() || '(未检测到局域网地址)'));
      makeLanQR();
      for (const c of conns) {
        if (!c.roomCode) continue;
        try { send(c, { t: 'lan', lan: now }); } catch (e) { }
      }
    }, 5000);
  });
}

module.exports = {
  TILES, GROUPS, CARDS, rooms,
  makeRoom, addPlayer, startGame, beginTurn, nextTurn, current, byId,
  doRoll, doBuy, doDecline, doEnd, doJailPay, doUseCard,
  doBuild, doSellHouse, doMortgage, doUnmortgage,
  calcRent, pay, liquidate, bankruptcy, ownsGroup, groupList, publicState, botStep, changed
};

#!/usr/bin/ucode
'use strict';

/*
 * prefap - preferred access point for Wi-Fi clients
 *
 * Clients without roaming logic (e.g. EV chargers) move to the other AP
 * when theirs restarts, and never come back. Every AP running prefap
 * announces its state to its peers over UDP: its access points (SSIDs) and
 * the clients associated with them, plus the client list of the
 * configuration. A client associated with this AP whose preferred AP is a
 * peer is disconnected (like "Disconnect" in LuCI: deauth, reason 5, short
 * ban) once that peer has been online with the same SSID for a while, so
 * it reconnects to the preferred AP.
 *
 * If the client does not show up on the preferred AP after a kick, it is
 * left alone for hold_time seconds: the preferred AP might be out of reach.
 *
 * The configuration (UCI prefap, sections "client") is kept the same on all
 * APs: the one with the highest revision wins, LuCI increments it on save.
 *
 * With the option prefap of a unifi instance, "Lock to AP" of the UniFi
 * controller is used as preferred AP too, instead of locking the client:
 * the controller sends every AP except the one a client is locked to a
 * deny entry of type lock2ap for it. The APs pass their deny lists on, and
 * a client denied by all online APs but one prefers that one. Clients of
 * the configuration take precedence.
 *
 * While an AP is offline, the controller lifts the locks to it: the other
 * APs no longer deny its clients, and it may take a while after it is back
 * until they get the deny entries again. So the locks are remembered: a
 * lock that disappears while its AP is offline, or before it came back, is
 * kept. The same holds after a restart of a denying AP: it comes back
 * without its deny entries until the controller sends them again. So a
 * lock that disappears counts as removed in UniFi only if all APs were
 * online since before it was seen last; otherwise it is kept, for at most
 * lock_hold seconds after the last AP came back.
 * The APs pass their remembered locks on to each other. An AP does not
 * take back a lock it dropped itself, else the APs would hand a dropped
 * lock back and forth.
 */

import * as socket from 'socket';
import * as uloop from 'uloop';
import { connect } from 'ubus';
import { cursor } from 'uci';
import { openlog, syslog } from 'log';

const PROTO = 1;

let cfg = {};
let clients = {};    // mac -> { name, label, ap }, the configuration
let active = {};     // mac -> { name, label, ap, source }, with the UniFi locks
let unifi = false;   // use the lock2ap entries of unifi
let deny = {};       // mac -> true, lock2ap entries of this AP
let locks = {};      // mac -> { ap, seen }, UniFi locks, remembered
let dropped = {};    // mac -> time a remembered lock was dropped
let hostnames = {};  // mac -> host name of the static DHCP leases
let rev = 0;
let me = '';

let peers = {};      // host -> { addr, seen, since, bss: { ssid: true }, sta: { mac: { ssid, signal } } }
let local = { bss: {}, sta: {} };   // mac -> { ssid, signal, iface }
let state = {};      // mac -> { kicked, hold_until, kicks }
let last_kick = 0;
let started = time();

let conn, sock;

function log(level, fmt, ...args) {
	syslog(level, fmt, ...args);
}

/* int(null) is 0: options that are not set need the default */
function num(v, dflt) {
	if (v == null || v == '')
		return dflt;

	let n = int(v);
	return (n == null || n != n) ? dflt : n;
}

/* the lock2ap entries the UniFi controller sent to this AP */
function load_unifi(uci) {
	unifi = false;
	deny = {};

	uci.foreach('unifi', 'instance_cfg', (s) => {
		if (s.prefap == '1' && s.enabled != '0')
			unifi = true;
	});

	if (!unifi)
		return;

	uci.foreach('unifi', 'system_cfg', (s) => {
		for (let k, v in s) {
			const m = match(k, /^macacl___(\d+)___acl___(\d+)___mac$/);
			if (!m)
				continue;

			const acl = 'macacl___' + m[1] + '___', ent = acl + 'acl___' + m[2] + '___';
			if (s[ent + 'type'] == 'lock2ap' && s[ent + 'status'] != 'disabled' &&
			    s[acl + 'status'] != 'disabled' && s[acl + 'acl___policy'] == 'deny')
				deny[lc(v)] = true;
		}
	});
}

function label(mac, name) {
	return name || hostnames[mac] || mac;
}

function load_config() {
	const uci = cursor();
	const m = uci.get_all('prefap', 'main') ?? {};

	cfg = {
		enabled:   m.enabled != '0',
		dry_run:   m.dry_run == '1',
		port:      num(m.port, 5248),
		interval:  num(m.interval, 10),
		settle:    num(m.settle, 300),
		kick_gap:  num(m.kick_gap, 60),
		ban_time:  num(m.ban_time, 60),
		verify:    num(m.verify, 300),
		hold_time: num(m.hold_time, 3600),
		lock_hold: num(m.lock_hold, 86400),
		peers:     (type(m.peer) == 'array') ? m.peer : (m.peer ? [ m.peer ] : [ '255.255.255.255' ])
	};
	rev = num(m.rev, 0);

	/* names of the static DHCP leases, for clients without a name */
	hostnames = {};
	uci.foreach('dhcp', 'host', (h) => {
		for (let m in (type(h.mac) == 'array' ? h.mac : split(h.mac ?? '', /\s+/)))
			if (m && h.name)
				hostnames[lc(m)] = h.name;
	});

	clients = {};
	uci.foreach('prefap', 'client', (s) => {
		const mac = lc(s.mac ?? '');
		if (match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) && s.ap)
			clients[mac] = { name: s.name ?? '', label: label(mac, s.name), ap: s.ap };
	});

	me = uci.get_first('system', 'system', 'hostname') ?? 'OpenWrt';

	load_unifi(uci);
}

/* a peer has a newer client list: take it over */
function store_config(new_rev, list) {
	const uci = cursor();

	uci.foreach('prefap', 'client', (s) => { uci.delete('prefap', s['.name']); });

	for (let c in list) {
		const mac = lc(c?.mac ?? '');
		if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) || type(c.ap) != 'string')
			continue;

		const s = uci.add('prefap', 'client');
		if (c.name)
			uci.set('prefap', s, 'name', '' + c.name);
		uci.set('prefap', s, 'mac', mac);
		uci.set('prefap', s, 'ap', c.ap);
	}

	uci.set('prefap', 'main', 'rev', '' + new_rev);
	uci.commit('prefap');
	log('notice', 'client list revision %d taken over from a peer', new_rev);
	load_config();
}

function client_list() {
	return map(sort(keys(clients)), (mac) => ({ mac, name: clients[mac].name, ap: clients[mac].ap }));
}

/* access points and clients of this device */
function scan_local() {
	const bss = {}, sta = {};

	/* list() with a pattern returns the signatures, not the names */
	for (let obj in conn.list() ?? []) {
		if (!match(obj, /^hostapd\.[^.]+$/))
			continue;

		const st = conn.call(obj, 'get_status');
		if (!st?.ssid || st.status != 'ENABLED')
			continue;

		bss[st.ssid] = true;

		const cl = conn.call(obj, 'get_clients')?.clients ?? {};
		for (let mac, c in cl)
			if (c.authorized)
				sta[lc(mac)] = { ssid: st.ssid, signal: c.signal, iface: substr(obj, 8) };
	}

	local = { bss, sta };
}

function announce() {
	const msg = sprintf('%J', {
		prefap: PROTO, host: me, rev, clients: client_list(),
		unifi, deny: unifi ? keys(deny) : [],
		locks: map(keys(locks), (mac) => [ mac, locks[mac].ap, time() - locks[mac].seen ]),
		bss: keys(local.bss),
		sta: map(keys(local.sta), (mac) => [ mac, local.sta[mac].ssid, local.sta[mac].signal ])
	});

	for (let addr in cfg.peers)
		if (sock.send(msg, 0, { address: addr, port: cfg.port }) == null)
			log('warn', 'sending to %s failed: %s', addr, socket.error());
}

function receive() {
	let addr = {};
	let data;

	for (; (data = sock.recv(65535, socket.MSG_DONTWAIT, addr)) != null; addr = {}) {
		let m;
		try { m = json(data); } catch (e) { continue; }

		if (type(m) != 'object' || m.prefap != PROTO || type(m.host) != 'string' || m.host == me)
			continue;

		const now = time();
		let p = peers[m.host];

		/* a peer that was gone counts as new */
		if (!p || now - p.seen > 3 * cfg.interval)
			p = peers[m.host] = { since: now };

		p.addr = addr.address;
		p.seen = now;
		p.rev = m.rev;
		p.unifi = m.unifi == true;
		p.deny = {};
		for (let mac in (type(m.deny) == 'array' ? m.deny : []))
			p.deny[lc(mac)] = true;

		/* remembered locks of the peer, e.g. after a restart of this AP */
		if (unifi && p.unifi)
			for (let l in (type(m.locks) == 'array' ? m.locks : [])) {
				if (type(l) != 'array' || type(l[1]) != 'string' || type(l[2]) != 'int' || l[2] < 0)
					continue;

				const mac = lc(l[0]), seen = now - l[2];
				if (dropped[mac] != null && seen <= dropped[mac])
					continue;
				if (!locks[mac] || locks[mac].seen < seen && locks[mac].ap == l[1])
					locks[mac] = { ap: l[1], seen };
			}
		p.bss = {};
		p.sta = {};

		for (let ssid in m.bss ?? [])
			p.bss[ssid] = true;

		for (let s in m.sta ?? [])
			if (type(s) == 'array')
				p.sta[lc(s[0])] = { ssid: s[1], signal: s[2] };

		if (num(m.rev, 0) > rev && type(m.clients) == 'array')
			store_config(num(m.rev, 0), m.clients);
	}
}

function peer_online(p, now) {
	return p && now - p.seen <= 3 * cfg.interval;
}

/* since when an AP is online, null if it is offline */
function ap_since(host, now) {
	if (host == me)
		return started;

	const p = peers[host];
	return peer_online(p, now) ? p.since : null;
}

/* since when all online APs are online, i.e. when the last one came back */
function all_since(now) {
	let latest = started;
	for (let host, p in peers)
		if (peer_online(p, now) && p.since > latest)
			latest = p.since;
	return latest;
}

function drop_lock(mac, now, fmt) {
	log('info', fmt, label(mac), locks[mac].ap);
	delete locks[mac];
	dropped[mac] = now;
}

/*
 * The clients to steer: the configuration, plus the clients locked to an AP
 * in UniFi. Such a client is denied by every AP but the one it is locked
 * to; only clients denied by all online APs running prefap but exactly one
 * count, and only if all of them pass on their lock2ap entries.
 */
function update_active(now) {
	active = {};

	for (let mac, c in clients)
		active[mac] = { ...c, source: 'config' };

	if (!unifi) {
		locks = {};
		dropped = {};
		return;
	}

	const latest = all_since(now);

	let complete = true;
	const nodes = { [me]: deny };
	for (let host, p in peers) {
		if (!peer_online(p, now))
			continue;
		if (!p.unifi) {
			complete = false;
			break;
		}
		nodes[host] = p.deny;
	}

	if (complete && length(nodes) >= 2) {
		const macs = {};
		for (let host, d in nodes)
			for (let mac in d)
				macs[mac] = true;

		for (let mac in macs) {
			const allowed = filter(keys(nodes), (host) => !nodes[host][mac]);

			if (length(allowed) == 1) {
				if (locks[mac]?.ap != allowed[0])
					log('info', '%s is locked to %s in UniFi', label(mac), allowed[0]);
				locks[mac] = { ap: allowed[0], seen: now };
				delete dropped[mac];
			}
			/* locked to an AP without prefap, or to another one */
			else if (locks[mac] && (!length(allowed) || nodes[locks[mac].ap]?.[mac]))
				drop_lock(mac, now, '%s is no longer locked to %s in UniFi');
		}

		/* no lock2ap entries anymore: removed in UniFi, unless an AP
		 * (its own or a denying one) came back after the lock was seen
		 * last */
		for (let mac, l in locks)
			if (!macs[mac] && nodes[l.ap] && latest <= l.seen)
				drop_lock(mac, now, '%s is no longer locked to %s in UniFi');
	}

	for (let mac, l in locks)
		if (ap_since(l.ap, now) != null && l.seen < latest && now - latest > cfg.lock_hold)
			drop_lock(mac, now, 'forgetting the lock of %s to %s');

	for (let mac, t in dropped)
		if (now - t > cfg.lock_hold)
			delete dropped[mac];

	for (let mac, l in locks)
		if (!active[mac])
			active[mac] = { name: '', label: label(mac), ap: l.ap,
					source: l.seen == now ? 'unifi' : 'unifi-remembered' };
}

function kick(mac, s, now) {
	const st = local.sta[mac];
	const c = active[mac];

	if (cfg.dry_run) {
		log('notice', 'dry run: would disconnect %s (%s) from %s, preferred AP %s',
		    mac, c.label, st.iface, c.ap);
	}
	else {
		log('notice', 'disconnecting %s (%s) from %s, preferred AP %s',
		    mac, c.label, st.iface, c.ap);
		conn.call('hostapd.' + st.iface, 'del_client',
			  { addr: mac, deauth: true, reason: 5, ban_time: cfg.ban_time * 1000 });
	}

	s.kicked = now;
	s.kicks = (s.kicks ?? 0) + 1;
	last_kick = now;
}

function steer() {
	const now = time();

	for (let mac, c in active) {
		const s = state[mac] ??= {};
		const p = peers[c.ap];

		/* arrived on its preferred AP (or the preferred AP is this one) */
		if (c.ap == me ? local.sta[mac] : (peer_online(p, now) && p.sta[mac])) {
			if (s.kicked || s.hold_until)
				log('info', '%s (%s) is on its preferred AP %s', mac, c.label, c.ap);
			delete s.kicked;
			delete s.hold_until;
			s.kicks = 0;
			continue;
		}

		/* kicked, but not on the preferred AP in time: leave it alone */
		if (s.kicked && now - s.kicked >= cfg.verify) {
			log('warn', '%s (%s) did not move to %s, retrying in %d s',
			    mac, c.label, c.ap, cfg.hold_time);
			delete s.kicked;
			s.hold_until = now + cfg.hold_time;
		}

		if (c.ap == me || !local.sta[mac] || s.kicked || (s.hold_until && now < s.hold_until))
			continue;

		/* the preferred AP must have been online for a while, with the SSID */
		if (!peer_online(p, now) || now - p.since < cfg.settle || !p.bss[local.sta[mac].ssid])
			continue;

		if (now - last_kick < cfg.kick_gap || now - started < cfg.interval * 3)
			continue;

		kick(mac, s, now);
	}
}

function status() {
	const now = time();
	const ps = {};
	const cl = [];
	const stations = [];

	for (let host, p in peers)
		ps[host] = {
			address: p.addr, online: peer_online(p, now), age: now - p.seen,
			since: now - p.since, rev: p.rev, ssids: keys(p.bss)
		};

	function where(mac) {
		if (local.sta[mac])
			return [ me, local.sta[mac] ];
		for (let host, p in peers)
			if (peer_online(p, now) && p.sta[mac])
				return [ host, p.sta[mac] ];
		return [ null, null ];
	}

	for (let mac in sort(keys(active))) {
		const c = active[mac], s = state[mac] ?? {};
		const [ host, st ] = where(mac);
		let st_name = !host ? 'offline' : host == c.ap ? 'preferred' : s.kicked ? 'disconnected' :
			(s.hold_until && now < s.hold_until) ? 'hold' : 'other';

		push(cl, {
			mac, name: c.name, ap: c.ap, source: c.source, at: host, ssid: st?.ssid, signal: st?.signal,
			state: st_name, hold: (s.hold_until && now < s.hold_until) ? s.hold_until - now : null,
			kicks: s.kicks ?? 0
		});
	}

	for (let mac, st in local.sta)
		push(stations, { mac, host: me, ssid: st.ssid, signal: st.signal });
	for (let host, p in peers)
		if (peer_online(p, now))
			for (let mac, st in p.sta)
				push(stations, { mac, host, ssid: st.ssid, signal: st.signal });

	return {
		host: me, rev, enabled: cfg.enabled, dry_run: cfg.dry_run, unifi,
		ssids: keys(local.bss), peers: ps, clients: cl, stations
	};
}

function tick() {
	const old_rev = rev;

	load_config();
	if (rev != old_rev)
		log('info', 'configuration revision %d', rev);

	scan_local();
	receive();
	announce();
	update_active(time());

	if (cfg.enabled)
		steer();
}

openlog('prefap', [ 'pid' ], 'daemon');
load_config();

uloop.init();

conn = connect();
if (!conn) {
	log('err', 'cannot connect to ubus');
	exit(1);
}

sock = socket.create(socket.AF_INET, socket.SOCK_DGRAM);
sock.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, true);
sock.setopt(socket.SOL_SOCKET, socket.SO_BROADCAST, true);
if (!sock.bind({ address: '0.0.0.0', port: cfg.port })) {
	log('err', 'cannot bind to port %d: %s', cfg.port, socket.error());
	exit(1);
}

uloop.handle(sock, () => receive(), uloop.ULOOP_READ);

conn.publish('prefap', {
	/* uhttpd and rpcd add ubus_rpc_session to every call */
	status: { call: () => status(), args: { ubus_rpc_session: 'string' } }
});

log('info', '%s: port %d, peers %s, %s%s', me, cfg.port, join(' ', cfg.peers),
    cfg.enabled ? 'enabled' : 'disabled', cfg.dry_run ? ', dry run' : '');

tick();
uloop.interval(cfg.interval * 1000, tick);
uloop.run();

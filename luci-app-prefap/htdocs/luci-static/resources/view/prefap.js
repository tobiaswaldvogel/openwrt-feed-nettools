'use strict';
'require view';
'require uci';
'require rpc';
'require form';
'require poll';
'require dom';

const callStatus = rpc.declare({
	object: 'prefap',
	method: 'status',
	expect: { '': {} }
});

const STATES = {
	preferred:    _('On its preferred AP'),
	other:        _('On another AP'),
	disconnected: _('Disconnected, moving to its preferred AP'),
	hold:         _('Did not move, left alone for now'),
	offline:      _('Not connected')
};

/* MAC address (lower case) -> host name of the static DHCP leases */
let hostnames = {};

function load_hostnames() {
	hostnames = {};
	for (const h of uci.sections('dhcp', 'host')) {
		const macs = Array.isArray(h.mac) ? h.mac : String(h.mac ?? '').split(/\s+/);
		for (const mac of macs)
			if (mac && h.name)
				hostnames[mac.toLowerCase()] = h.name;
	}
}

function client_name(name, mac) {
	return name || hostnames[String(mac ?? '').toLowerCase()] || '';
}

const SOURCES = {
	config:             _('Clients list'),
	unifi:              _('UniFi "Lock to AP"'),
	'unifi-remembered': _('UniFi "Lock to AP" (remembered, its AP was offline)')
};

function duration(s) {
	if (s == null)
		return '-';
	if (s < 120)
		return '%ds'.format(s);
	if (s < 7200)
		return '%dm'.format(Math.floor(s / 60));
	if (s < 172800)
		return '%dh'.format(Math.floor(s / 3600));
	return '%dd'.format(Math.floor(s / 86400));
}

function peers_text(st) {
	const parts = [];

	for (const host in st.peers ?? {}) {
		const p = st.peers[host];
		parts.push(p.online
			? _('%s (%s): online for %s').format(host, p.address, duration(p.since))
			: _('%s (%s): offline').format(host, p.address));
	}

	return parts.length ? parts.join(', ') : _('none seen yet');
}

function status_error(e) {
	return { error: e?.message ?? String(e) };
}

function render_status(st) {
	if (st?.error)
		return E('p', { 'class': 'alert-message warning' },
			 _('The status of prefap is not available: %s. If the service is running, log out and in again (new access rights).').format(st.error));

	if (!st?.host)
		return E('p', { 'class': 'alert-message warning' },
			 _('The prefap service is not running.'));

	const rows = (st.clients ?? []).map(c => E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td' }, client_name(c.name, c.mac) || '-'),
		E('td', { 'class': 'td' }, c.mac),
		E('td', { 'class': 'td' }, c.ap),
		E('td', { 'class': 'td' }, SOURCES[c.source] ?? c.source),
		E('td', { 'class': 'td' }, c.at ? '%s%s'.format(c.at, c.ssid ? ' (%s)'.format(c.ssid) : '') : '-'),
		E('td', { 'class': 'td' }, c.signal != null ? '%d dBm'.format(c.signal) : '-'),
		E('td', { 'class': 'td' }, (STATES[c.state] ?? c.state) +
			(c.hold ? ' (%s)'.format(duration(c.hold)) : ''))
	]));

	return E('div', {}, [
		E('p', {}, [
			E('strong', {}, _('This AP') + ': '), st.host,
			st.dry_run ? E('em', {}, ' – ' + _('dry run, clients are not disconnected')) : '',
			!st.enabled ? E('em', {}, ' – ' + _('disabled')) : '',
			st.unifi ? E('em', {}, ' – ' + _('uses "Lock to AP" of UniFi')) : '',
			E('br'),
			E('strong', {}, _('Other APs') + ': '), peers_text(st)
		]),
		E('table', { 'class': 'table cbi-section-table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th' }, _('MAC address')),
				E('th', { 'class': 'th' }, _('Preferred AP')),
				E('th', { 'class': 'th' }, _('Source')),
				E('th', { 'class': 'th' }, _('Connected to')),
				E('th', { 'class': 'th' }, _('Signal')),
				E('th', { 'class': 'th' }, _('State'))
			]),
			...(rows.length ? rows : [ E('tr', { 'class': 'tr placeholder' },
				E('td', { 'class': 'td' }, E('em', {}, _('No clients configured')))) ])
		])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(status_error),
			uci.load('prefap'),
			uci.load('dhcp').catch(function() {})
		]);
	},

	render: function([ st ]) {
		let m, s, o;

		load_hostnames();

		m = new form.Map('prefap', _('Preferred access point'),
			_('Wi-Fi clients without roaming logic, such as EV chargers, stay on the other AP after their AP restarts. ' +
			  'A client listed here that is connected to an AP other than its preferred one is disconnected, ' +
			  'as with "Disconnect" in the wireless status, once the preferred AP has been online for a while, ' +
			  'so it reconnects to the preferred AP. If both APs are not online, nothing happens. ' +
			  'The list is the same on all APs running prefap: changes are passed on to the others.'));

		s = m.section(form.NamedSection, 'main', 'prefap', _('Status'));
		s.render = function() {
			const node = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Status')),
				E('div', { 'id': 'prefap-status' }, render_status(st))
			]);

			poll.add(function() {
				return callStatus().catch(status_error).then(function(st) {
					const el = document.getElementById('prefap-status');
					if (el)
						dom.content(el, render_status(st));
				});
			}, 10);

			return node;
		};

		s = m.section(form.GridSection, 'client', _('Clients'),
			_('Clients by MAC address, with the AP they should be connected to. ' +
			  'With "Lock to AP" as preferred AP in the UniFi settings, clients locked to an AP in the controller are added; an entry here takes precedence.'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;

		o = s.option(form.Value, 'name', _('Name'),
			_('Default: the host name of the static DHCP lease.'));
		o.rmempty = true;
		o.textvalue = function(section_id) {
			return client_name(this.cfgvalue(section_id), uci.get('prefap', section_id, 'mac')) || '-';
		};

		o = s.option(form.Value, 'mac', _('MAC address'));
		o.datatype = 'macaddr';
		o.rmempty = false;
		for (const sta of (st.stations ?? []).sort((a, b) => a.mac.localeCompare(b.mac)))
			o.value(sta.mac, '%s%s (%s, %s, %d dBm)'.format(sta.mac,
				hostnames[sta.mac] ? ' ' + hostnames[sta.mac] : '', sta.host, sta.ssid, sta.signal ?? 0));
		/* clients of the static leases that are not connected right now */
		for (const mac of Object.keys(hostnames).sort())
			if (!(st.stations ?? []).some(sta => sta.mac == mac))
				o.value(mac, '%s %s (%s)'.format(mac, hostnames[mac], _('not connected')));
		o.textvalue = function(section_id) {
			const mac = this.cfgvalue(section_id);
			return mac ? '%s%s'.format(mac, hostnames[mac.toLowerCase()] ? ' (%s)'.format(hostnames[mac.toLowerCase()]) : '') : '-';
		};

		o = s.option(form.ListValue, 'ap', _('Preferred AP'));
		o.rmempty = false;
		const aps = new Set();
		if (st.host)
			aps.add(st.host);
		for (const host in st.peers ?? {})
			aps.add(host);
		for (const sec of uci.sections('prefap', 'client'))
			if (sec.ap)
				aps.add(sec.ap);
		for (const host of [ ...aps ].sort())
			o.value(host);

		s = m.section(form.NamedSection, 'main', 'prefap', _('Settings'));
		s.tab('general', _('General'));
		s.tab('advanced', _('Advanced'));

		o = s.taboption('general', form.Flag, 'enabled', _('Enabled'));
		o.default = o.enabled;
		o.rmempty = false;

		o = s.taboption('general', form.Flag, 'dry_run', _('Dry run'),
			_('Only log which clients would be disconnected.'));

		o = s.taboption('advanced', form.DynamicList, 'peer', _('Other APs'),
			_('Addresses the announcements are sent to. Default: the broadcast address. Changing it restarts the service.'));
		o.datatype = 'ip4addr';
		o.placeholder = '255.255.255.255';

		o = s.taboption('advanced', form.Value, 'port', _('Port'),
			_('UDP port of the announcements, the same on all APs.'));
		o.datatype = 'port';
		o.placeholder = '5248';

		o = s.taboption('advanced', form.Value, 'interval', _('Interval'),
			_('Seconds between announcements and checks.'));
		o.datatype = 'range(2,300)';
		o.placeholder = '10';

		o = s.taboption('advanced', form.Value, 'settle', _('Settle time'),
			_('Seconds the preferred AP has to be online before clients are moved to it.'));
		o.datatype = 'uinteger';
		o.placeholder = '300';

		o = s.taboption('advanced', form.Value, 'kick_gap', _('Gap between disconnects'),
			_('Seconds between two disconnects, so the clients move one at a time.'));
		o.datatype = 'uinteger';
		o.placeholder = '60';

		o = s.taboption('advanced', form.Value, 'ban_time', _('Ban time'),
			_('Seconds a disconnected client may not reconnect to this AP.'));
		o.datatype = 'uinteger';
		o.placeholder = '60';

		o = s.taboption('advanced', form.Value, 'verify', _('Time to move'),
			_('Seconds a disconnected client has to appear on its preferred AP.'));
		o.datatype = 'uinteger';
		o.placeholder = '300';

		o = s.taboption('advanced', form.Value, 'hold_time', _('Hold time'),
			_('Seconds a client that did not move is left alone before the next try.'));
		o.datatype = 'uinteger';
		o.placeholder = '3600';

		this.map = m;
		return m.render();
	},

	/* the highest revision of the client list wins on all APs */
	handleSave: function(ev) {
		const m = this.map;

		return m.save(function() {
			const rev = parseInt(uci.get('prefap', 'main', 'rev') ?? '0') || 0;
			uci.set('prefap', 'main', 'rev', String(rev + 1));
		});
	}
});

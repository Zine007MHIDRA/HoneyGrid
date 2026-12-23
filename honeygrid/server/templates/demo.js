/* Public demo: the real console page on sample data.
   Loaded in <head> on /demo only. It replaces fetch before the page's own script runs and answers every
   /api/ call here in the browser, so a visitor never reads or changes anything on the server.
   Addresses come from the ranges reserved for documentation (RFC 5737) and scores match threat_intel.py. */
(function () {
    'use strict';

    var SAFE = 'Authorized Operator Test';
    var NETWORKS = {
        tor: { threat_score: 95, connection_type: 'Tor Exit Node (Anonymized)', is_tor: true, is_vpn_proxy: true },
        vpn: { threat_score: 65, connection_type: 'Commercial VPN / Web Proxy', is_tor: false, is_vpn_proxy: true },
        cloud: { threat_score: 50, connection_type: 'Cloud Datacenter / VPS Scanner', is_tor: false, is_vpn_proxy: false },
        home: { threat_score: 15, connection_type: 'Residential / Corporate ISP', is_tor: false, is_vpn_proxy: false },
        safe: { threat_score: 0, connection_type: SAFE, is_tor: false, is_vpn_proxy: false }
    };
    var AGENTS = {
        'cURL CLI': 'curl/8.7.1',
        'Python Requests (Automated Script)': 'python-requests/2.32.3',
        'Golang HTTP Client': 'Go-http-client/1.1',
        'Google Chrome Browser': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Mozilla Firefox': 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
    };
    var SOURCES = {
        frankfurt: { attacker_ip: '203.0.113.42', net: 'tor', geo_city: 'Frankfurt', geo_region: 'Hesse', geo_country: 'Germany', geo_isp: 'Sample Tor Relay', geo_asn: 'AS64496', geo_lat: 50.11, geo_lon: 8.68 },
        amsterdam: { attacker_ip: '198.51.100.7', net: 'vpn', geo_city: 'Amsterdam', geo_region: 'North Holland', geo_country: 'Netherlands', geo_isp: 'Sample VPN', geo_asn: 'AS64497', geo_lat: 52.37, geo_lon: 4.9 },
        ashburn: { attacker_ip: '192.0.2.180', net: 'cloud', geo_city: 'Ashburn', geo_region: 'Virginia', geo_country: 'United States', geo_isp: 'Sample Cloud', geo_asn: 'AS64498', geo_lat: 39.04, geo_lon: -77.49 },
        singapore: { attacker_ip: '192.0.2.61', net: 'cloud', geo_city: 'Singapore', geo_region: 'Singapore', geo_country: 'Singapore', geo_isp: 'Sample Hosting', geo_asn: 'AS64499', geo_lat: 1.35, geo_lon: 103.82 },
        lyon: { attacker_ip: '203.0.113.9', net: 'home', geo_city: 'Lyon', geo_region: 'Auvergne-Rhône-Alpes', geo_country: 'France', geo_isp: 'Sample Broadband', geo_asn: 'AS64500', geo_lat: 45.76, geo_lon: 4.84 },
        saopaulo: { attacker_ip: '198.51.100.88', net: 'vpn', geo_city: 'São Paulo', geo_region: 'São Paulo', geo_country: 'Brazil', geo_isp: 'Sample VPN', geo_asn: 'AS64497', geo_lat: -23.55, geo_lon: -46.63 },
        office: { attacker_ip: '198.51.100.200', net: 'safe', geo_city: 'London', geo_region: 'England', geo_country: 'United Kingdom', geo_isp: 'Sample Office Network', geo_asn: 'AS64501', geo_lat: 51.51, geo_lon: -0.13 },
        tokyo: { attacker_ip: '203.0.113.77', net: 'tor', geo_city: 'Tokyo', geo_region: 'Tokyo', geo_country: 'Japan', geo_isp: 'Sample Tor Relay', geo_asn: 'AS64502', geo_lat: 35.68, geo_lon: 139.65 },
        toronto: { attacker_ip: '192.0.2.214', net: 'cloud', geo_city: 'Toronto', geo_region: 'Ontario', geo_country: 'Canada', geo_isp: 'Sample Cloud', geo_asn: 'AS64498', geo_lat: 43.65, geo_lon: -79.38 }
    };
    var DEVICES = {
        laptop: { gpu_renderer: 'ANGLE (NVIDIA GeForce RTX 3060)', screen_res: '1920x1080', cpu_cores: 12, device_memory: 8, local_lan_ip: '192.168.1.24', client_timezone: 'Europe/Amsterdam', client_platform: 'Win32' },
        linux: { gpu_renderer: 'Mesa Intel(R) UHD Graphics 620', screen_res: '1366x768', cpu_cores: 8, client_timezone: 'Europe/Paris', client_platform: 'Linux x86_64' }
    };

    var HIDDEN = 'hidden in the demo';
    var MINUTE = 60000;
    var now = Date.now();

    function decoy(id, type, label, days, planted) {
        return {
            id: id, token_type: type, label: label, description: planted, trigger_count: 0,
            created_at: new Date(now - days * 1440 * MINUTE).toISOString(),
            metadata: type === 'keepass' ? {} : { canary_url: HIDDEN }
        };
    }
    var tokens = [
        decoy('demo_aws', 'aws', 'aws-prod-keys', 21, 'Build server home folder'),
        decoy('demo_env', 'env', 'billing-service.env', 18, 'Project backup'),
        decoy('demo_pdf', 'pdf', 'Q4_Compensation_Review', 14, 'Finance shared drive'),
        decoy('demo_web', 'web', 'wiki-admin-link', 12, 'Internal wiki'),
        decoy('demo_git', 'git', 'infra-terraform', 6, 'Developer workspace'),
        decoy('demo_kdbx', 'keepass', 'passwords.kdbx', 3, 'IT desktop')
    ];

    var nextId = 1;
    var incidents = [];
    function addHit(source, tokenId, tool, minutesAgo, device) {
        var src = SOURCES[source];
        var agent = AGENTS[tool];
        var hit = Object.assign({
            id: nextId++, token_id: tokenId, timestamp: new Date(Date.now() - minutesAgo * MINUTE).toISOString(),
            is_local_ip: false, client_tool: tool, user_agent: agent, http_method: 'GET', request_path: HIDDEN, query_params: '',
            mitre_technique: src.net === 'safe' ? 'Audit / Authorized Operator Validation' : 'T1552: Unsecured Credentials',
            raw_headers: { accept: device ? 'text/html,application/xhtml+xml' : '*/*', 'user-agent': agent }
        }, NETWORKS[src.net], src, device ? DEVICES[device] : {});
        delete hit.net;
        incidents.unshift(hit);
        tokens.forEach(function (t) { if (t.id === tokenId) t.trigger_count++; });
        return hit;
    }
    // Oldest first. The Frankfurt address works its way through three decoys.
    addHit('office', 'demo_web', 'Google Chrome Browser', 418, 'laptop');
    addHit('lyon', 'demo_web', 'Mozilla Firefox', 365, 'linux');
    addHit('singapore', 'demo_env', 'Golang HTTP Client', 312);
    addHit('frankfurt', 'demo_aws', 'cURL CLI', 236);
    addHit('ashburn', 'demo_env', 'Golang HTTP Client', 191);
    addHit('frankfurt', 'demo_env', 'Python Requests (Automated Script)', 174);
    addHit('amsterdam', 'demo_pdf', 'Google Chrome Browser', 128, 'laptop');
    addHit('frankfurt', 'demo_git', 'Python Requests (Automated Script)', 97);
    addHit('saopaulo', 'demo_pdf', 'Google Chrome Browser', 71);
    addHit('ashburn', 'demo_aws', 'cURL CLI', 44);
    addHit('frankfurt', 'demo_aws', 'cURL CLI', 26);

    var upcoming = [
        ['tokyo', 'demo_aws', 'cURL CLI'],
        ['toronto', 'demo_env', 'Golang HTTP Client'],
        ['tokyo', 'demo_git', 'Python Requests (Automated Script)'],
        ['amsterdam', 'demo_web', 'Google Chrome Browser', 'laptop']
    ];
    var played = 0;
    function nextHit() {
        var h = upcoming[played++ % upcoming.length];
        return addHit(h[0], h[1], h[2], 0, h[3]);
    }

    var safeIps = [{ ip: '198.51.100.200', label: 'Office network' }];
    function isSafe(ip) { return safeIps.some(function (s) { return s.ip === ip; }); }

    /* ---------- The API, answered locally ---------- */
    function stats() {
        var countries = {};
        incidents.forEach(function (i) { countries[i.geo_country] = (countries[i.geo_country] || 0) + 1; });
        return {
            total_tokens: tokens.length,
            total_incidents: incidents.length,
            high_threat_incidents: incidents.filter(function (i) { return i.threat_score >= 50 || i.is_vpn_proxy; }).length,
            unique_attackers: new Set(incidents.map(function (i) { return i.attacker_ip; })).size,
            top_countries: Object.keys(countries).map(function (c) { return { country: c, count: countries[c] }; })
                .sort(function (a, b) { return b.count - a.count; }).slice(0, 5)
        };
    }
    function detail(id) {
        var inc = incidents.find(function (i) { return i.id === id; });
        if (!inc) return null;
        var line = incidents.filter(function (i) { return i.attacker_ip === inc.attacker_ip; }).reverse();
        var browser = /Browser|Firefox|Safari/.test(inc.client_tool);
        var safe = isSafe(inc.attacker_ip);
        return {
            incident: inc,
            timeline: line,
            summary: {
                first_seen: line[0].timestamp, last_seen: line[line.length - 1].timestamp, hit_count: line.length,
                tokens_touched: Array.from(new Set(line.map(function (i) { return i.token_id; }))), is_safelisted: safe
            },
            signals: [
                { key: 'tor', label: 'Tor exit node', active: inc.is_tor },
                { key: 'vpn', label: 'VPN / anonymizing proxy', active: inc.is_vpn_proxy },
                { key: 'datacenter', label: 'Cloud datacenter / VPS range', active: /datacenter/i.test(inc.connection_type) },
                { key: 'scripted', label: browser ? 'Automated tooling' : 'Automated tooling (' + inc.client_tool + ')', active: !browser },
                { key: 'browser_probe', label: 'Browser hardware probe captured', active: !!inc.gpu_renderer },
                { key: 'safelisted', label: 'Operator safe list', active: safe }
            ]
        };
    }
    function answer(path, query, body) {
        var id = /^\/api\/incidents\/(\d+)$/.exec(path);
        if (id) {
            var d = detail(Number(id[1]));
            return d ? [200, d] : [404, { error: 'Not found' }];
        }
        switch (path) {
            case '/api/auth/me':
                return [200, { authenticated: true, is_admin: false, must_change_password: false, user: { id: 'demo', email: 'Demo visitor', role: 'operator' } }];
            case '/api/stats': return [200, stats()];
            case '/api/tokens': return [200, tokens];
            case '/api/incidents':
                var q = (query.get('q') || '').toLowerCase();
                return [200, incidents.filter(function (i) {
                    return !q || [i.attacker_ip, i.geo_country, i.geo_city, i.geo_isp, i.token_id, i.client_tool].join(' ').toLowerCase().includes(q);
                }).slice(0, Number(query.get('limit')) || 50)];
            case '/api/safelist':
                return [200, { safe_ips: safeIps, client_ip: '198.51.100.23', is_client_safe: isSafe('198.51.100.23') }];
            case '/api/safelist/add':
                if (!/^[0-9a-f.:]{3,45}$/i.test(body.ip || '')) return [400, { message: 'Enter a single valid IP address.' }];
                if (!isSafe(body.ip)) safeIps.push({ ip: body.ip, label: body.label || 'Added in the demo' });
                return [200, { status: 'success', message: 'Demo: ' + body.ip + ' is on the sample safe list.' }];
            case '/api/safelist/remove':
                safeIps = safeIps.filter(function (s) { return s.ip !== body.ip; });
                return [200, { status: 'success', message: 'Demo: ' + body.ip + ' is off the sample safe list.' }];
            case '/api/contain/isolate':
                return [200, { status: 'success', message: 'Demo: ' + body.ip + ' would now be blocked on the sensor host. Nothing was blocked.' }];
            case '/api/tokens/create':
                var t = decoy('demo_new_' + (tokens.length + 1), body.token_type, String(body.label || 'Decoy').slice(0, 80), 0, body.description || '');
                tokens.unshift(t);
                return [200, { status: 'success', token: t, download_url: '#', canary_url: HIDDEN }];
        }
        return [403, { error: 'demo', message: 'Not available in the demo.' }];
    }

    var realFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
        var url = new URL(typeof input === 'string' ? input : input.url || String(input), location.href);
        if (url.origin !== location.origin) return realFetch(input, init);
        var body = {};
        try { body = JSON.parse((init && init.body) || '{}'); } catch (e) {}
        var a = answer(url.pathname, url.searchParams, body);
        return Promise.resolve(new Response(JSON.stringify(a[1]), { status: a[0], headers: { 'Content-Type': 'application/json' } }));
    };

    /* ---------- Page touches: the strip, the paced hits, the actions that need an account ---------- */
    var OFF = [
        ['#logout-btn, #logout-all-btn, #password-menu-btn', 'There is no account in the demo.'],
        ['a[download]', 'Downloads need an account: a real decoy carries its own callback address.'],
        ['#copy-canary, #view-traps [data-copy]', 'Callback addresses are hidden in the demo.']
    ];
    document.addEventListener('click', function (e) {
        var el = e.target.closest ? e.target.closest('button, a') : null;
        if (!el) return;
        for (var i = 0; i < OFF.length; i++) {
            if (el.matches(OFF[i][0])) {
                e.preventDefault(); e.stopImmediatePropagation();
                window.toast(OFF[i][1], 'info');
                return;
            }
        }
        if (el.id === 'sim-btn') {
            e.preventDefault(); e.stopImmediatePropagation();
            nextHit(); window.refreshData();
        }
    }, true);

    document.addEventListener('DOMContentLoaded', function () {
        document.documentElement.classList.add('is-demo');
        var strip = document.createElement('div');
        strip.className = 'demo-strip';
        strip.setAttribute('role', 'note');
        strip.innerHTML = '<b>Demo</b><span>Sample data. Nothing here is real.</span>' +
            '<a href="https://github.com/Zine007MHIDRA/HoneyGrid" rel="noopener">Source</a><a href="/login">Sign in</a>';
        document.body.insertBefore(strip, document.body.firstChild);
        document.querySelector('.band .wordmark').href = '/';
        document.getElementById('tenant-scope-text').textContent = 'Demo workspace';
        var sim = document.getElementById('sim-btn');
        sim.classList.remove('quiet');
        sim.textContent = 'Trigger a hit';
        sim.title = 'Make a sample intruder touch a decoy';
        // The palette lists the same account actions; COMMANDS belongs to the page's own script
        for (var i = COMMANDS.length - 1; i >= 0; i--) if (COMMANDS[i].meta === 'Account') COMMANDS.splice(i, 1);
        COMMANDS.unshift({ label: 'Trigger a sample hit', meta: 'Demo', run: function () { nextHit(); window.refreshData(); } });
    });

    window.addEventListener('load', function () {
        function paced(wait) {
            setTimeout(function () {
                if (played >= upcoming.length) return;
                // Leave someone reading an incident alone, and don't pile hits up in a background tab
                if (!document.hidden && !document.querySelector('dialog[open]')) { nextHit(); window.refreshData(); paced(45000); }
                else paced(8000);
            }, wait);
        }
        paced(8000);
    });
})();

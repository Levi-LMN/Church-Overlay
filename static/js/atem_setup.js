(() => {
    const el = id => document.getElementById('atem-' + id);
    const note = el('note'), ip = el('address'), results = el('results');
    const render = s => {
        el('health').textContent = s.connected
            ? [s.model, 'Connected', 'Program ' + s.program, 'Preview ' + s.preview].join(' · ')
            : s.status === 'Connecting' ? 'Connecting… Check Ethernet and IP if this persists.' : s.status;
    };
    async function post(path, body) {
        const r = await fetch('/api/atem/' + path, {
            method:'POST', headers:{'Content-Type':'application/json','X-ATEM-Control':'1'},
            body: JSON.stringify(body), signal:AbortSignal.timeout(10000)
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.error || 'Request failed');
        return data;
    }
    async function save(address) {
        try {
            const state = await post('setup', {ip:address});
            ip.value = address;
            note.textContent = address ? 'Address saved. Waiting for hardware confirmation.' : 'Switcher disabled.';
            render(state);
        } catch (e) { note.textContent = e.message; }
    }
    el('save').onclick = () => {
        if (ip.value.trim()) save(ip.value.trim());
        else note.textContent = 'Enter an address or use Find devices.';
    };
    el('disable').onclick = () => save('');
    el('discover').onclick = async () => {
        results.replaceChildren();
        el('discover').disabled = true;
        note.textContent = 'Looking for Blackmagic devices…';
        try {
            const {devices} = await post('discover', {});
            note.textContent = devices.length ? 'Choose your ATEM, then save and connect.'
                : 'No devices found. Check the network or enter the IP manually.';
            for (const device of devices) {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn btn-ghost';
                button.textContent = device.name + ' · ' + device.ip;
                button.onclick = () => { ip.value = device.ip; ip.focus(); };
                results.append(button);
            }
        } catch (e) { note.textContent = e.message; }
        finally { el('discover').disabled = false; }
    };
    async function poll() {
        try {
            if (!document.hidden) {
                const r = await fetch('/api/atem/state', {cache:'no-store',signal:AbortSignal.timeout(3000)});
                if (!r.ok) throw new Error();
                const data = await r.json();
                render(data);
                if (data.connected) note.textContent = note.textContent.startsWith('Address saved') ? '' : note.textContent;
            }
        } catch { el('health').textContent = 'Server unavailable'; }
        finally { setTimeout(poll, 2000); }
    }
    poll();
})();

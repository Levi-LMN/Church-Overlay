(() => {
    const byId = id => document.getElementById(id);
    const cameras = byId('camera-panel'), overlay = byId('overlay-panel');
    const pad = cameras.querySelector('.switcher'), buttons = [...pad.querySelectorAll('[data-action]')];
    const link = byId('atem-link'), feedback = byId('atem-feedback');
    const tips = {
        'Setup needed': 'Ask an admin to connect the switcher in Settings.',
        Connecting: 'Waiting for the ATEM. Check its Ethernet cable and address.',
        Unavailable: 'Switcher unavailable. Retrying…',
        Offline: 'No connection to the server. Retrying…'
    };
    let state, timer, pollRequest, generation = 0, busy = false, expected, warning = '';
    const active = () => !cameras.hidden && !document.hidden;
    const modes = [...pad.querySelectorAll('[data-mode]')], rotate = byId('rotate');
    const form = byId('camera-times');
    let mode = localStorage.getItem('camera-tap') || 'manual', timings;
    function selectMode(next) {
        mode = next;
        pad.dataset.mode = mode;
        modes.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.mode === mode)));
        byId('program-hint').textContent = mode === 'auto' ? 'Tap a camera to transition to it'
            : mode === 'cut' ? 'Tap a camera to switch immediately' : 'On air';
        if (state) draw(state);
    }
    modes.forEach(b => b.onclick = () => {
        selectMode(b.dataset.mode);
        localStorage.setItem('camera-tap', mode);
    });
    selectMode(mode);
    if (form) form.onsubmit = async e => {
        e.preventDefault();
        const result = byId('times-result');
        try {
            const seconds = [...form.querySelectorAll('input')].map(i => i.valueAsNumber);
            const r = await fetch('/api/atem/timings', {
                method:'POST', headers:{'Content-Type':'application/json','X-ATEM-Control':'1'},
                body:JSON.stringify({seconds}), signal:AbortSignal.timeout(4000)
            });
            const data = await r.json();
            result.textContent = r.ok ? 'Saved for the next rotation.' : data.error;
        } catch { result.textContent = 'Could not confirm settings.'; }
    };
    function draw(data) {
        state = data;
        const ready = !!data.connected;
        if (data.timings) {
            if (!timings && form) form.querySelectorAll('input').forEach((el,i) => el.value = data.timings[i]);
            timings = data.timings;
        }
        const running = data.rotation;
        const method = running?.mode || (mode === 'auto' ? 'auto' : 'cut');
        rotate.dataset.action = running ? 'stop' : 'rotate';
        rotate.textContent = running ? 'Stop rotation' : 'Start rotation with ' + method;
        byId('rotation-time').textContent = running ? method + ' / ' + data.remaining + 's' : '';
        byId('rotation-list').textContent = (running?.seconds || timings || [])
            .map((t,i) => t ? (data.labels?.[i] || 'Cam ' + (i+1)) + ' ' + t + 's' : '')
            .filter(Boolean).join(' / ');
        modes.forEach(b => b.disabled = busy || !!running);
        pad.toggleAttribute('data-offline', !ready);
        link.textContent = data.status;
        link.classList.toggle('connected', ready);
        byId('atem-model').textContent = data.model || 'ATEM Mini Pro';
        for (const bus of ['program','preview']) {
            const n = data[bus];
            byId(bus + '-source').textContent = !ready ? '—' : n === 0 ? 'Black'
                : data.labels[n-1] || 'Source ' + n;
        }
        if (!ready) expected = null;
        if (expected && !data.pending) {
            if (data[expected.field] !== expected.value && !data.moving)
                warning = 'Change unconfirmed. Check the switcher before trying again.';
            expected = null;
        }
        feedback.textContent = !ready ? tips[data.status] || data.status
            : data.black ? 'Fade to black is active on the switcher.'
            : data.moving ? 'Transition in progress…'
            : busy || data.pending ? 'Waiting for the switcher…' : warning || data.notice || '';
        for (const button of buttons) {
            const {action, input} = button.dataset;
            const n = Number(input);
            button.disabled = busy || (action !== 'stop' && (!ready || data.pending || data.moving
                || (action === 'rotate' && data.black)));
            if (input !== undefined) button.setAttribute('aria-pressed', String(ready && data[action] === n));
            const label = button.querySelector('span');
            if (label) label.textContent = ready ? data.labels[n-1] : 'Camera ' + n;
        }
    }
    function stopPolling() {
        generation++;
        clearTimeout(timer);
        pollRequest?.abort();
    }
    function schedule(ms) {
        clearTimeout(timer);
        if (active() && !busy) timer = setTimeout(poll, ms);
    }
    async function poll() {
        if (!active() || busy) return;
        const seq = generation;
        const controller = pollRequest = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 2200);
        try {
            const r = await fetch('/api/atem/state', {cache:'no-store',signal:controller.signal});
            if (!r.ok) throw new Error();
            const data = await r.json();
            if (seq === generation) draw(data);
        } catch {
            if (seq === generation) draw({status:'Offline'});
        } finally {
            clearTimeout(timeout);
            if (seq === generation) schedule(state?.pending ? 90 : state?.connected ? 250 : 1200);
        }
    }
    async function send(button) {
        if (!active() || busy || !state?.connected || button.disabled) return;
        stopPolling();
        const seq = generation;
        let {action, input} = button.dataset;
        if (action === 'program' && mode === 'auto') action = 'take';
        const take = action === 'auto' || action === 'cut';
        const body = {action, revision:state.revision};
        if (input !== undefined) body.input = Number(input);
        if (action === 'rotate') body.mode = mode === 'auto' ? 'auto' : 'cut';
        busy = true;
        warning = '';
        draw(state);
        const target = take ? {field:'program',value:state.preview} : {field:action,value:body.input};
        try {
            const r = await fetch('/api/atem/command', {
                method:'POST', headers:{'Content-Type':'application/json','X-ATEM-Control':'1'},
                body:JSON.stringify(body),signal:AbortSignal.timeout(2500)
            });
            const data = await r.json();
            if (seq !== generation) return;
            if (r.ok) {
                expected = ['rotate','stop'].includes(action) ? null
                    : action === 'take' ? {field:'program',value:body.input} : target;
                draw(data);
            } else warning = data.error || 'Check the current switcher state.';
        } catch {
            warning = 'Command unconfirmed. Check the current switcher state.';
            draw({status:'Offline'});
        } finally {
            busy = false;
            // Never retry a command. Always read back both buses first.
            schedule(0);
        }
    }
    buttons.forEach(button => button.onclick = () => send(button));
    function refresh() {
        stopPolling();
        expected = null;
        warning = '';
        draw({status:'Checking'});
        schedule(0);
    }
    let overlayScroll = 0;
    function switchTab() {
        const camera = location.hash === '#cameras';
        if (camera && !overlay.hidden) overlayScroll = window.scrollY;
        overlay.hidden = byId('status-banner').hidden = camera;
        cameras.hidden = !camera;
        byId(camera ? 'overlay-tab' : 'camera-tab').removeAttribute('aria-current');
        byId(camera ? 'camera-tab' : 'overlay-tab').setAttribute('aria-current','page');
        byId('status-pill').hidden = camera;
        byId('status-pill').style.display = camera ? 'none' : '';
        window.scrollTo(0, camera ? 0 : overlayScroll);
        refresh();
    }
    window.addEventListener('hashchange', switchTab);
    document.addEventListener('visibilitychange', refresh);
    window.addEventListener('pageshow', refresh);
    switchTab();
})();

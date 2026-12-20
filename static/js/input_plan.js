(() => {
    const form = document.getElementById('input-plan');
    const names = [...form.querySelectorAll('[type=text]')];
    const times = [...form.querySelectorAll('[type=number]')];
    const save = form.querySelector('button'), note = document.getElementById('plan-note');
    function display(data) {
        names.forEach((el,i) => el.value = data.labels[i]);
        times.forEach((el,i) => el.value = data.timings[i]);
    }
    async function load() {
        try {
            const r = await fetch('/api/atem/state', {cache:'no-store',signal:AbortSignal.timeout(4000)});
            if (!r.ok) throw new Error();
            display(await r.json());
            for (const el of form.elements) el.disabled = false;
            note.textContent = '';
        } catch { note.textContent = 'Unable to load inputs. Refresh to retry.'; }
    }
    form.onsubmit = async e => {
        e.preventDefault();
        save.disabled = true;
        note.textContent = 'Saving...';
        try {
            const labels = names.map(el => el.value.trim());
            const seconds = times.map(el => el.valueAsNumber);
            const r = await fetch('/api/atem/timings', {
                method:'POST', headers:{'Content-Type':'application/json','X-ATEM-Control':'1'},
                body:JSON.stringify({labels,seconds}), signal:AbortSignal.timeout(5000)
            });
            const data = await r.json();
            if (r.ok) display(data);
            note.textContent = r.ok ? 'Saved. Names are live. Times apply on the next start.' : data.error;
        } catch { note.textContent = 'Save unconfirmed. Reload to check.'; }
        finally { save.disabled = false; }
    };
    load();
})();

(() => {
    const info=document.getElementById('library-info');
    if (!info) return;
    let latest, version;
    window.restoreLibrary=()=>{
        if (!latest) return;
        for (const type of ['minister','sermon']) {
            const select=document.getElementById(type+'-dropdown');
            if (!select) continue;
            const old=select.value;
            select.querySelector('[data-online]')?.remove();
            const group=document.createElement('optgroup');
            group.dataset.online='true';
            group.label='Online library';
            for (const row of latest[type+'s']) {
                const opt=document.createElement('option');
                opt.value='saved-'+row.id;
                opt.dataset.title=row.title || '';
                opt.dataset.name=row.name || '';
                opt.dataset.minister=row.minister_name || '';
                opt.dataset.verse=row.bible_verse || '';
                opt.textContent=[row.name,row.title,row.minister_name].filter(Boolean).join(' / ');
                group.appendChild(opt);
            }
            if(group.children.length) select.insertBefore(group,select.children[1] || null);
            select.value=old;
            if (!select.value) select.selectedIndex=0;
            document.getElementById('btn-sel-'+type).disabled=!select.value;
        }
        if (staged?.data?.id?.toString().startsWith('cloud_') &&
            !latest[staged.type+'s'].some(x=>x.id===staged.data.id)) {
            staged=null;
            clearHighlights();
            renderStagedPreview();
            setLiveBtnState(false);
            showToast('Library updated. Select your item again.','info');
        }
    };
    async function poll(){
        try {
            if (document.hidden) return;
            const response=await fetch('/library/status',{cache:'no-store',signal:AbortSignal.timeout(5000)});
            if (!response.ok) return;
            const data=await response.json();
            if(!data.enabled) return;
            info.hidden=!data.console && !data.checked && data.status==='Not connected';
            info.textContent='Online library / '+data.status+(data.checked?' / Last copy '+new Date(data.checked*1000).toLocaleString():'');
            if(data.console) {
                const a=document.createElement('a');
                a.href='/library/setup';
                a.target='_blank';
                a.rel='noopener';
                a.textContent=data.checked?'Manage':'Connect';
                info.appendChild(a);
            }
            const next=JSON.stringify([data.ministers,data.sermons]);
            latest=data;
            if(next!==version) {window.restoreLibrary(); version=next;}
        } catch { info.textContent='Library status unavailable'; }
        finally { setTimeout(poll,10000); }
    }
    poll();
})();

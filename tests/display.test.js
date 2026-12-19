const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync('templates/display.html','utf8')
    .split('<script>')[1].split('</script>')[0];

function display(t) {
    t.mock.timers.enable({apis:['setTimeout','setInterval']});
    const elements = {};
    function element(id) {
        const classes = new Set();
        return elements[id] ??= {
            textContent:'', style:{setProperty(){}}, getBoundingClientRect(){},
            removeAttribute(){this.style={};},
            classList:{add:x=>classes.add(x),remove:x=>classes.delete(x),contains:x=>classes.has(x)}
        };
    }
    const context = vm.createContext({
        setTimeout,clearTimeout,setInterval,clearInterval,
        document:{documentElement:element('root'),getElementById:element,querySelector:element,querySelectorAll:()=>[]}
    });
    new vm.Script(source);
    vm.runInContext(source.split('    startPolling();')[0],context);
    return {show:context.updateDisplay, el:element, tick:ms=>t.mock.timers.tick(ms)};
}
const scene = (version,name) => ({version,mode:'minister',minister:{name},animation:'none'});

test('hide cancels entrances, stale responses and in-flight switches', t=>{
    const {show,el,tick}=display(t);
    show({...scene(1,'First'),animation:'typewriter'});
    show({version:2,mode:'hidden'});
    tick(100);
    assert.equal(el('lower-third').classList.contains('visible'),false);
    show(scene(3,'Second'));
    show(scene(4,'Third'));
    show({version:5,mode:'hidden'});
    show(scene(6,'Final'));
    show(scene(4,'Third'));
    tick(500);
    assert.equal(el('main-title').textContent,'Final');
    assert.equal(el('lower-third').classList.contains('visible'),true);
});

test('ticker finishes typing before hold and cancels pending collapse on switch', t=>{
    const {show,el,tick}=display(t);
    const state=scene(1,'Main');
    state.animation_settings={ticker_enabled:true,ticker_delay:0,typewriter_speed:100};
    state.minister.secondary_messages=[{text:'A long message',enter_animation:'typewriter',display_duration:1}];
    show(state);
    tick(0);
    for(let i=0;i<16;i++) tick(100);
    assert.equal(el('secondary-msg').textContent,'A long message');
    assert.equal(el('secondary-msg').style.display,'block');
    show({...state,version:2});
    tick(0);
    show({version:3,mode:'hidden'});
    show(scene(4,'New'));
    tick(300);
    assert.equal(el('primary-block').style.display,'block');
    assert.equal(el('secondary-msg').style.display,'none');
});

test('repeat shows the minister between complete passes and stops on hide', t=>{
    const {show,el,tick}=display(t);
    const state=scene(1,'Speaker');
    state.animation_settings={ticker_enabled:true,ticker_delay:4,ticker_duration:6,ticker_end_behavior:'loop'};
    state.minister.secondary_messages=[{text:'Second',sort_order:2},{text:'First',sort_order:1}];
    show(state);
    for(let pass=0;pass<2;pass++) {
        tick(3999);
        assert.equal(el('primary-block').style.display,'block');
        assert.equal(el('secondary-msg').style.display,'none');
        tick(1);
        for(const text of ['First','Second']) {
            tick(550);
            assert.equal(el('secondary-msg').textContent,text);
            assert.equal(el('primary-block').style.display,'none');
            tick(6000);
            tick(420);
        }
    }
    show({version:2,mode:'hidden'});
    tick(10000);
    assert.equal(el('secondary-msg').style.display,'none');
    assert.equal(el('lower-third').classList.contains('visible'),false);
});

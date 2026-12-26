/* Offline candidate test. Serve the real bundle from UI_DIR, but never contact a gateway. */
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const ui = path.resolve(process.env.UI_DIR || path.resolve(__dirname,'../../internal/webassets/static'));
function gate() {
  let free;
  const promise=new Promise(resolve=>{free=resolve});
  return {promise,free};
}

(async()=>{
  const browser=await chromium.launch({...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? {executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE} : {channel:'chrome'}),headless:true});
  const a=gate(), b=gate(), stale=gate();
  let ready=false;
  try {
    const page=await browser.newPage({locale:'en-US',viewport:{width:1420,height:880},serviceWorkers:'block'});
    page.setDefaultTimeout(6000);
    const errors=[], posts=[], sessions=[];
    const hosts=['Alpha','Beta'].map((name,i)=>({
      id:(i?'b':'a').repeat(32),name,user:'tester',address:'127.0.0.1',port:22,state:'connected'
    }));
    let hold=false,blocked=false,returned=false,otp=0;
    const wait=async (fn,msg)=>{
      for(let n=0;n<130;n++){if(fn())return;await page.waitForTimeout(35)}
      throw Error(msg);
    };
    page.on('pageerror',e=>errors.push(e.message));
    await page.addInitScript(()=>{
      // Simulate a transport whose close notification is delayed until after
      // another transport has already connected and received its own grant.
      window.mockLinks=[];
      window.WebSocket=class {
        static CONNECTING=0;static OPEN=1;static CLOSING=2;static CLOSED=3;
        constructor(url){
          this.url=url;
          this.bufferedAmount=0;
          this.readyState=0;
          this.frames=[];
          mockLinks.push(this);
          queueMicrotask(()=>{
            if(this.readyState!==0)return;
            this.readyState=1;
            this.onopen?.({});
            this.receive({type:'status',state:'connected',writable:false});
          });
        }
        receive(frame){this.onmessage?.({data:JSON.stringify(frame)})}
        send(s){
          const f=JSON.parse(s);
          this.frames.push(f);
          if(f.type==='control')queueMicrotask(()=>this.receive({
            type:'control',state:'connected',writable:f.action==='takeover'
          }));
        }
        close(code=1000){this.readyState=3;this.onclose?.({code})}
      };
    });
    await page.route('**/*',async r=>{
      const url=new URL(r.request().url()), p=url.pathname;
      if(url.origin!=='https://local.test')return r.abort();
      const asset={'/':'index.html','/app.js':'app.js','/app.css':'app.css','/sw.js':'sw.js'}[p];
      if(asset)return r.fulfill({path:path.join(ui,asset)});
      if(!p.startsWith('/api/'))return r.abort();
      let json={};
      if(p==='/api/auth/status')json={initialized:true};
      if(p==='/api/auth/me')json={authenticated:true,username:'mock',csrf_token:'mock-only'};
      if(p==='/api/hosts')json={hosts};
      if(p==='/api/snippets')json={snippets:[]};
      if(p==='/api/auth-challenges'){otp++;json={challenges:[]}}
      if(p==='/api/sessions' && r.request().method()==='POST'){
        const data=r.request().postDataJSON();
        const host=hosts.find(h=>h.id===data.host_id);
        posts.push(host.name);
        await (host===hosts[0]?a:b).promise;
        json={session_id:(host===hosts[0]?'c':'d').repeat(32),name:host.name,host_id:host.id,state:'connected',tmux:false};
        sessions.push(json);
      }else if(p==='/api/sessions'){
        json={sessions:[...sessions],total:sessions.length,truncated:false};
        if(hold){hold=false;blocked=true;await stale.promise;returned=true}
      }
      await r.fulfill({json});
    });

    const active=page.getByRole('button',{name:/Release control|释放控制/});
    const passive=page.getByRole('button',{name:/Take control|接管输入/});
    const frames=()=>page.evaluate(()=>mockLinks[0].frames.filter(f=>f.type==='resize'));
    const settle=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>setTimeout(resolve,75)))));
    await page.goto('https://local.test/');
    await page.locator('.host-name').first().waitFor();
    await settle();
    await page.locator('.host-name',{hasText:'Alpha'}).click();
    await wait(()=>posts.length>0,'first POST missing');
    // Two distinct controls bypass the normal single-button disabled state.
    await page.locator('.new-tab').click();
    await page.locator('.picker-row',{hasText:'Alpha'}).click();
    await page.locator('.host-name',{hasText:'Beta'}).click();
    await wait(()=>posts.includes('Beta'),'a different host was blocked');
    assert.deepEqual(posts,['Alpha','Beta']);
    console.log('PASS two simultaneous Alpha actions -> 1 POST, independent Beta -> 1 POST');

    hold=true;
    await page.locator('.nav-button[data-page="sessions"]').click();
    await wait(()=>blocked,'could not delay pre-creation GET');
    a.free();
    await active.waitFor();
    await settle();
    stale.free();
    await wait(()=>returned,'old GET did not finish');
    await settle();
    assert.equal(await page.locator('.terminal-pane').count(),1,'obsolete GET removed new terminal');
    assert.equal(await page.evaluate(()=>mockLinks[0].readyState),1);
    const atReturn=otp;
    await wait(()=>otp>atReturn,'OTP poll ended while second host still connecting');
    console.log('PASS delayed old list ignored, OTP poll remains live while Beta is pending');

    const before=await frames();
    assert.ok(before.length,'no initial size grant');
    await page.evaluate(()=>{
      for(let i=0;i<40;i++){
        window.dispatchEvent(new Event('resize'));
        window.visualViewport.dispatchEvent(new Event('resize'));
      }
    });
    await settle();
    const after=await frames();
    assert.equal(after.length,before.length,'redundant resize messages');
    await page.setViewportSize({width:1210,height:690});
    await page.waitForFunction(n=>mockLinks[0].frames.filter(f=>f.type==='resize').length>n,after.length);
    await settle();
    const sized=await frames();
    assert.notDeepEqual(sized.at(-1),after.at(-1));
    console.log('PASS 80 unchanged resize events ->',after.length-before.length,'messages, changed viewport ->',sized.length-after.length);

    await active.click();
    await passive.waitFor();
    await passive.click();
    await active.waitFor();
    await settle();
    assert.equal((await frames()).length,sized.length+1,'must reassert dimensions on new grant');
    await active.click();
    await passive.waitFor();
    await page.evaluate(()=>{
      const old=mockLinks[0];
      old.readyState=2;
      old.receive({type:'output',data:'old bytes',cursor:987});
      window.dispatchEvent(new Event('online'));
    });
    await page.waitForFunction(()=>mockLinks.length===2&&mockLinks[1].readyState===1);
    await settle();
    assert.equal(await page.evaluate(()=>mockLinks[1].frames.filter(f=>f.action==='takeover'||f.cursor===987).length),0,'retry grabbed input or acknowledged stale bytes');
    await passive.click();
    await active.waitFor();
    await page.evaluate(()=>{
      mockLinks[0].receive({type:'control',state:'connected',writable:false});
      mockLinks[0].receive({type:'output',data:'discard',cursor:988});
      mockLinks[0].close(1011);
    });
    await settle();
    assert.equal(await active.count(),1,'old close revoked current grant');
    await page.keyboard.type('x');
    await page.waitForFunction(()=>mockLinks[1].frames.some(f=>f.type==='input'&&f.data==='x'));
    assert.equal(await page.evaluate(()=>mockLinks[1].frames.filter(f=>f.cursor===987||f.cursor===988).length),0);
    console.log('PASS reacquisition resizes, background reconnect stays passive, stale frames/close/ACK ignored');

    b.free();
    await page.waitForFunction(()=>mockLinks.length===3&&mockLinks[2].frames.some(f=>f.action==='takeover'));
    await settle();
    const finalOtp=otp;
    await page.waitForTimeout(950);
    assert.equal(otp,finalOtp,'OTP poll continued after completion');
    assert.deepEqual(posts,['Alpha','Beta']);
    assert.deepEqual(errors,[]);
    ready=true;
    console.log('PASS both deliberate connections succeeded, challenge poll stopped');
  }finally{
    a.free();b.free();stale.free();
    if(!ready)await new Promise(resolve=>setTimeout(resolve,100));
    await browser.close();
  }
})().catch(e=>{console.error(e);process.exitCode=1});

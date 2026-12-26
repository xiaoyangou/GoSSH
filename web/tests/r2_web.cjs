const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const app=path.resolve(process.env.UI_DIR || path.resolve(__dirname,'../../internal/webassets/static'));
(async () => {
  const browser=await chromium.launch({...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? {executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE} : {channel:'chrome'}),headless:true});
  try{
    const page=await browser.newPage({locale:'en-US', viewport:{width:1420,height:880}, serviceWorkers:'block'});
    page.setDefaultTimeout(5000);
    const failures=[], frames=[], sockets=[];
    const host={id:"a".repeat(32),name:"Ali test",user:"testing",address:"127.0.0.1",port:22,state:"connected"};
    const sessions=[{session_id:"b".repeat(32),host_id:host.id,name:'Existing',state:'connected',tmux:false}];
    page.on('pageerror',e=>failures.push(e.message));
    await page.route('**/*', async route=>{
      const u=new URL(route.request().url()),name=u.pathname;
      if(u.origin!=='https://local.test') return route.abort();
      const asset={'/':'index.html','/app.js':'app.js','/app.css':'app.css','/sw.js':'sw.js'}[name];
      if(asset) return route.fulfill({path:path.join(app,asset)});
      if(!name.startsWith('/api/')) return route.abort();
      let json={};
      if(name==='/api/auth/status') json={initialized:true};
      if(name==='/api/auth/me') json={authenticated:true,username:"test",csrf_token:"test-only"};
      if(name==='/api/hosts') json={hosts:[host]};
      if(name==='/api/snippets') json={snippets:[]};
      if(name==='/api/sessions') {
        if(route.request().method()==='POST') {
          const r={session_id:'c'.repeat(32),host_id:host.id,name:'New',state:'connected',tmux:false};
          sessions.push(r);json=r;
        }else json={sessions,total:sessions.length,truncated:false};
      }
      await route.fulfill({json});
    });
    await page.routeWebSocket(/\/ws\?/,socket=>{
      const id=socket.url().split('/').at(-2);
      sockets.push(socket);
      socket.onMessage(msg=>{
        const f=JSON.parse(msg);
        frames.push({...f,id});
        if(f.type==='control') socket.send(JSON.stringify({type:"control",writable:f.action==='takeover',state:'connected'}));
      });
      socket.send(JSON.stringify({type:"status",writable:false,state:"connected"}));
    });
    const wait=async check=>{for(let i=0;i<100;i++){if(check())return;await page.waitForTimeout(35)}throw Error('missing event '+JSON.stringify(frames))};
    const count=()=>frames.filter(f=>f.action==='takeover').length;
    const release=page.getByRole('button',{name:/Release control|释放控制/});
    const take=page.getByRole('button',{name:/Take control|接管输入/});
    try{
      await page.goto('https://local.test/');
      await page.locator('.host-name').first().click();
      await release.waitFor();
      await wait(()=>count()===1&&frames.some(f=>f.type==='resize'));
      await page.keyboard.type('xyz');
      await wait(()=>frames.filter(f=>f.type==='input').map(f=>f.data).join('')==='xyz');
      console.log('PASS new SSH automatically requests takeover, resizes after grant and accepts input');
      await release.click();
      await take.waitFor();
      await page.keyboard.type('a');
      await sockets[0].close({code:1011,reason:'test reconnect'});
      await wait(()=>sockets.length===2);
      await page.waitForTimeout(300);
      assert.equal(count(),1);
      assert.equal(frames.filter(f=>f.type==='input').map(f=>f.data).join(''),'xyz');
      console.log('PASS release preserved on retry, no input while observing');
      await take.click();
      await release.waitFor();
      assert.equal(count(),2);
      await page.getByText('Existing',{exact:true}).first().click();
      await wait(()=>sockets.length===3);
      await take.waitFor();
      assert.equal(count(),2);
      assert.equal(frames.filter(f=>f.id===sessions[0].session_id&&f.type==='control').length,0);
      console.log('PASS manual takeover and passive view of another session');
      assert.deepEqual(failures,[]);
    }catch(e){
      console.log('page state',(await page.locator("body").innerText()).slice(0,540),failures,frames);
      throw e;
    }
  }finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1});

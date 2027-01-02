const fs=require('node:fs');
const path=require('node:path');
const http=require('node:http');
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const fixtures=process.env.BASELINE_UI_DIR;
const candidate=path.resolve(__dirname,'../../internal/webassets/static');
const pageSize=45;
const jobs=Array.from({length:183},(_,i)=>({job_id:'item-'+(100+i),host_id:i===182?'b':'a',owner:'oauth:mcp',state:i===182?'failed':'succeeded',exit_code:i===182?3:0,duration_ms:10}));
async function run(browser,dir){
  let mode='ok',log=[],errors=[];
  const srv=http.createServer(async(req,res)=>{
    const u=new URL(req.url,'http://localhost'), key=u.pathname;
    log.push([key,req.url]);
    const web={'/':'index.html','/app.js':'app.js','/app.css':'app.css','/sw.js':'sw.js'};
    if(!key.startsWith('/api/')){
      const type=key==='/'?'text/html':key.endsWith('.js')?'application/javascript':key.endsWith('.css')?'text/css':'application/octet-stream';
      res.setHeader('Cache-Control',['/','/sw.js'].includes(key)?'no-store':'public, max-age=3600');
      res.setHeader('Content-Type',type);
      return res.end(web[key]?fs.readFileSync(path.join(dir,web[key])):'static');
    }
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Content-Type','application/json');
    await new Promise(r=>setTimeout(r,45));
    let reply={};
    switch(key){
      case '/api/auth/status':reply={initialized:mode!=='uninitialized'};break;
      case '/api/auth/me':
        if(mode==='ok')reply={authenticated:true,username:'demo',csrf_token:'only-a-test'};
        else {res.statusCode=401;reply={error:{message:'login'}}}
        break;
      case '/api/hosts':reply={hosts:[{id:'a',name:'Alpha',user:'tester',address:'localhost'},{id:'b',name:'Beta',user:'tester',address:'localhost'}]};break;
      case '/api/sessions':reply={sessions:[{session_id:'z',state:'connected',host_id:'a',name:'test'}],truncated:false};break;
      case '/api/snippets':reply={snippets:[{name:'Example',command:'pwd'}]};break;
      case '/api/jobs':{
        const offset=Number(u.searchParams.get('offset')||0);
        const next=Math.min(jobs.length,offset+(u.searchParams.has('limit')?pageSize:50));
        reply={jobs:jobs.slice(offset,next),total:jobs.length,next_cursor:next,truncated:next<jobs.length};break;
      }
      case '/api/transfers':reply={transfers:[]};break;
    }
    res.end(JSON.stringify(reply));
  });
  await new Promise(resolve=>srv.listen(0,'127.0.0.1',resolve));
  const url='http://127.0.0.1:'+srv.address().port;
  const context=await browser.newContext({viewport:{width:1280,height:900}});
  const page=await context.newPage();
  page.setDefaultTimeout(5000);
  page.on('pageerror',e=>errors.push(e.message));
  const count=k=>log.filter(x=>x[0]===k).length;
  const start=async()=>{
    await page.goto(url);
    await page.locator('.host-name').first().waitFor();
    await page.waitForFunction(()=>!!navigator.serviceWorker.controller);
    await page.waitForTimeout(200);
  };
  try{
    await start();
    const initial=log.filter(x=>x[0].startsWith('/api/')).map(x=>x[0]);
    const result={initial,js:count('/app.js'),css:count('/app.css')};
    const cached=await page.evaluate(async()=>{
      const c=await caches.open((await caches.keys()).find(s=>s.startsWith('gossh-public-') || s.startsWith('cloudssh-public-')));
      return (await c.keys()).map(x=>new URL(x.url).pathname)
    });
    assert.ok(cached.every(x=>x!=='/'&&!x.startsWith('/api/')));
    assert.ok(cached.includes('/app.js'));
    if(dir===candidate){
      assert.equal(initial.length,3);
      assert.equal(count('/api/auth/status'),0);
      assert.equal(count('/api/sessions'),1);
      assert.equal(count('/api/snippets'),0);
      assert.equal(await page.locator('.host-main [data-host="a"].online').count(),1);
      assert.equal(await page.locator('.host-main [data-host="b"].online').count(),0);
    }
    const go=async section=>page.locator('.nav-button[data-page="'+section+'"]').click();
    await go('jobs');
    await page.locator('tbody tr').first().waitFor();
    result.jobs=await page.locator('tbody tr').count();
    if(dir===candidate){
      assert.equal(result.jobs,183);
      assert.match(await page.locator('.page[data-page=jobs] h1').innerText(), /183$/);
      await page.locator('#global-search').fill('Beta');
      assert.equal(await page.locator('tbody tr:visible').count(),1);
      assert.match(await page.locator('tbody tr:visible').innerText(),/exit 3/);
      await page.locator('#global-search').fill('');
      assert.equal(await page.locator('tbody tr:visible').count(),183);
      await go('snippets');
      await page.getByText('Example',{exact:true}).first().waitFor();
      assert.equal(count('/api/snippets'),1);
      console.log('PASS pagination + filter + exit code + snippets on demand');
    }
    log=[];
    await start();
    result.warmJS=count('/app.js');
    assert.equal(result.warmJS,0);
    if(dir===candidate){
      for(const state of ['login','uninitialized']){
        mode=state;
        await page.goto(url);
        await page.locator('.login-card').waitFor();
        assert.match(await page.locator('.login-card').innerText(),state==='login'?/Sign in|登录/i:/Initialize administrator|初始化管理员/i);
      }
      console.log('PASS both login and initial setup');
    }
    assert.deepEqual(errors,[]);
    console.log(path.basename(dir),JSON.stringify(result));
    return result;
  }catch(e){console.error('failure',log,errors,(await page.locator("body").innerText()).slice(0,500));throw e}
  finally{await context.close();srv.closeAllConnections();srv.close()}
}
(async()=>{
  const b=await chromium.launch({...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? {executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE} : {channel:'chrome'}),headless:true});
  try{
    const old=fixtures ? await run(b,path.resolve(fixtures)) : null;
    const next=await run(b,candidate);
    if (!old) return;
    assert.ok(next.initial.length<old.initial.length && next.jobs>old.jobs);
    assert.ok(next.js<=old.js && next.css<=old.css);
  }finally{await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

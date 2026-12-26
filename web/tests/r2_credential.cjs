// Compare the archived UI and the candidate on the same isolated synthetic API.
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright");
async function run(browser, ui) {
  const page = await browser.newPage({viewport:{width:1370,height:860},serviceWorkers:"block"});
  const host = {id:"a".repeat(32), name:"Mock host", address:"127.0.0.1", port:22, user:"fixture", has_credential:true,auth_type:"password"};
  const sessionCSRF="fixture-only";
  const requests=[],errors=[];
  const preview=page.locator('dialog[open] textarea[readonly]');
  const btn=name=>page.getByRole("button",{name,exact:true});
  page.setDefaultTimeout(5000);
  page.on("pageerror",e=>errors.push(e.message));
  let delayNext=false, resume;
  await page.clock.install();
  await page.route("**/*",async route=>{
    const req=route.request(),url=new URL(req.url()), p=url.pathname;
    if(url.origin!=="https://local.test")return route.abort();
    const file={"/":"index.html","/app.css":"app.css","/app.js":"app.js","/sw.js":"sw.js"}[p];
    if(file)return route.fulfill({path:path.join(ui,file)});
    if(!p.startsWith("/api/"))return route.abort();
    let json={};
    if(p==="/api/auth/status") json={initialized:true};
    if(p==="/api/auth/me") json={authenticated:true,username:"admin",csrf_token:sessionCSRF};
    if(p==="/api/hosts") json={hosts:[host]};
    if(p==="/api/sessions") json={sessions:[],total:0,truncated:false};
    if(p==="/api/hosts/"+host.id+"/credential/reveal"){
      const data=req.postDataJSON();
      assert.equal(req.method(),"POST");
      assert.equal(req.headers()["x-csrf-token"],sessionCSRF);
      assert.deepEqual(Object.keys(data),["kind"]);
      requests.push(data.kind);
      if(delayNext){
        delayNext=false;
        await new Promise(r=>resume=r);
      }
      json={value:data.kind==="private_key"?"synthetic key\nsecond line":"fixture password"};
    }
    return route.fulfill({json}).catch(()=>{});
  });
  const waitForPending=async()=>{
    for(let n=0;n<100;n++){
      if(resume)return;
      await new Promise(r=>setTimeout(r,12));
    }
    throw Error("request not received");
  };
  const release=async()=>{
    const finish=resume;
    resume=undefined;
    finish();
    await page.waitForTimeout(110);
  };
  const clear=async()=>{
    assert.ok(await preview.evaluate(n=>n.hidden && n.value===""));
  };
  const password=btn("显示已保存密码"), key=btn("显示已保存私钥");
  try{
    await page.goto("https://local.test/");
    await btn("编辑").click();
    await password.waitFor();
    assert.equal(requests.length,0);
    await clear();
    await password.click();
    await preview.waitFor();
    assert.ok((await preview.inputValue())==="fixture password");
    await btn("隐藏明文").click();
    await clear();
    await key.click();
    await preview.waitFor();
    assert.ok((await preview.inputValue())==="synthetic key\nsecond line");
    await page.clock.fastForward(28000);
    assert.equal(await preview.isVisible(),true);
    await page.clock.fastForward(2100);
    await clear();
    console.log("PASS explicit, one-field display and 30-second timeout");
    await password.click();
    await preview.waitFor();
    await page.evaluate(()=>{
      Object.defineProperty(document,"hidden",{configurable:true,value:true});
      document.dispatchEvent(new Event("visibilitychange"));
      delete document.hidden;
    });
    await clear();
    await key.click();
    await preview.waitFor();
    await page.evaluate(()=>window.dispatchEvent(new Event("pagehide")));
    await clear();
    console.log("PASS background tab and pagehide clear the value");
    delayNext=true;
    await password.click();
    await waitForPending();
    await key.click();
    await preview.waitFor();
    await release();
    assert.ok((await preview.inputValue())==="synthetic key\nsecond line");
    const element=await preview.elementHandle();
    await btn("取消").click();
    // The open attribute is removed before the browser dispatches close.
    // Wait until the close handler has removed the dialog from the document.
    await page.waitForFunction(n=>!n.isConnected,element);
    assert.ok(await element.evaluate(n=>n.value===""));
    await btn("编辑").click();
    await clear();
    delayNext=true;
    await password.click();
    await waitForPending();
    await btn("取消").click();
    await btn("编辑").click();
    await release();
    await clear();
    console.log("PASS delayed replies cannot overwrite another preview or reopen a closed one");
    await btn("取消").click();
    await page.locator(".host-actions").getByRole("button",{name:"⋯",exact:true}).click();
    await page.locator("dialog[open]").getByRole("button",{name:"复制",exact:true}).click();
    await page.locator('dialog[open] form').waitFor();
    assert.equal(await password.count(),0);
    assert.equal(await key.count(),0);
    assert.equal(await preview.count(),0);
    await btn("取消").click();
    await page.locator('.sidebar-heading button').click();
    await page.locator('dialog[open] form').waitFor();
    assert.equal(await password.count(),0);
    assert.equal(await key.count(),0);
    assert.equal(await preview.count(),0);
    assert.deepEqual(errors,[]);
    console.log("PASS new and duplicate host forms never offer the saved credential");
    return requests;
  } finally {resume?.();await page.close()}
}
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE?{executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE}:{channel:"chrome"})});
  try{
    const expected=process.env.R2_UI_DIR?await run(browser,path.resolve(process.env.R2_UI_DIR)):null;
    const actual=await run(browser,path.resolve(__dirname,"../../internal/webassets/static"));
    if(expected){assert.deepEqual(actual,expected);console.log("PASS matching archived R2 browser behavior and request sequence")}
  } finally { await browser.close() }
})().catch(e=>{ console.error(e); process.exitCode=1 });

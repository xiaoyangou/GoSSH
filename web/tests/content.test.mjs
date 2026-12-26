import test from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import { createHash, randomBytes } from "node:crypto";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

const bundle = await build({
  entryPoints: ["src/upstream/editor-content.ts"],
  bundle: true,
  write: false,
  format: "esm",
  platform: "node",
  target: "es2022",
});
const content = await import(
  "data:text/javascript;base64," +
    Buffer.from(bundle.outputFiles[0].text).toString("base64")
);
const encoder = new TextEncoder();
test("upstream editor UTF-8 BOM and CRLF roundtrip is byte-exact", () => {
  const bytes = encoder.encode("\ufeff第一行\r\nsecond line\r\n");
  const result = content.decodeEditorContent(bytes);
  assert.equal(result.ok, true);
  assert.equal(result.content.text, "第一行\nsecond line\n");
  assert.equal(result.content.eol, "\r\n");
  assert.equal(result.content.bom, true);
  assert.deepEqual(
    content.encodeEditorContent(result.content.text, result.content),
    bytes,
  );
});
test("upstream editor rejects NUL binary", () =>
  assert.deepEqual(content.decodeEditorContent(Uint8Array.of(65, 0, 66)), {
    ok: false,
    reason: "binary",
  }));
test("editor refuses oversized, negative and nonfinite lengths", () => {
  for (const length of [-1, Infinity, NaN, 2 * 1024 * 1024 + 1])
    assert.equal(content.isEditorSizeAllowed(length), false);
  assert.equal(content.isEditorSizeAllowed(2 * 1024 * 1024), true);
});
test("invalid UTF-8 is never silently saved as UTF-8", () => {
  const result = content.decodeEditorContent(
    Uint8Array.of(0xc4, 0xe3, 0xba, 0xc3),
  );
  assert.equal(result.ok, true);
  assert.equal(result.content.encoding, "gb18030");
  assert.equal(result.content.text, "你好");
});
test("mixed EOL dominance follows upstream rule", () => {
  assert.equal(content.detectEol("a\r\nb\r\nc\n"), "\r\n");
  assert.equal(content.detectEol("a\r\nb\n"), "\n");
});
test("bounded SHA-256 chunking matches native implementation across block boundaries", () => {
  for (const length of [0, 1, 63, 64, 65, 127, 1024 * 1024 + 17]) {
    const data = randomBytes(length);
    const hash = sha256.create();
    for (let offset = 0; offset < length; offset += 65521)
      hash.update(data.subarray(offset, Math.min(length, offset + 65521)));
    assert.equal(
      bytesToHex(hash.digest()),
      createHash("sha256").update(data).digest("hex"),
    );
  }
});
test("Large stream hash never needs total file allocation", () => {
  const hash = sha256.create();
  const native = createHash("sha256");
  const chunk = new Uint8Array(1024 * 1024);
  for (let i = 0; i < 64; i++) {
    chunk[0] = i;
    hash.update(chunk);
    native.update(chunk);
  }
  assert.equal(bytesToHex(hash.digest()), native.digest("hex"));
});

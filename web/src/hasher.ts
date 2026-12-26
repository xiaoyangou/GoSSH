import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
// A separate worker keeps the UI responsive and bounds hashing memory independently of file size.
self.onmessage = async (event: MessageEvent<{ file: File }>) => {
  try {
    const file = event.data.file;
    const hash = sha256.create();
    const chunk = 1024 * 1024;
    for (let offset = 0; offset < file.size; offset += chunk) {
      hash.update(
        new Uint8Array(
          await file
            .slice(offset, Math.min(offset + chunk, file.size))
            .arrayBuffer(),
        ),
      );
      self.postMessage({
        progress: Math.min(offset + chunk, file.size),
        size: file.size,
      });
    }
    self.postMessage({ sha256: bytesToHex(hash.digest()) });
  } catch (error) {
    self.postMessage({
      error: error instanceof Error ? error.message : "hash failed",
    });
  }
};

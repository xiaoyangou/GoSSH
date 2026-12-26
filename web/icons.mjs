// Generate install icons from the same vector as the favicon. Run with npm run icons.
import { chromium } from "playwright";
import { readFile, writeFile } from "node:fs/promises";
const svg = await readFile("public/icon.svg", "utf8");
const browser = await chromium.launch(
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
    : { channel: "chrome" },
);
try {
  const page = await browser.newPage();
  for (const size of [180, 192, 512]) {
    const png = await page.evaluate(
      async ({ size, svg }) => {
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = size;
        const img = new Image();
        img.src =
          "data:image/svg+xml;charset=utf-8," +
          encodeURIComponent(
            svg
              .replace('rx="44"', 'rx="0"')
              .replaceAll('="192"', '="' + size + '"'),
          );
        await img.decode();
        canvas.getContext("2d").drawImage(img, 0, 0, size, size);
        return canvas.toDataURL().split(",")[1];
      },
      { size, svg },
    );
    await writeFile("public/icon-" + size + ".png", Buffer.from(png, "base64"));
  }
} finally {
  await browser.close();
}

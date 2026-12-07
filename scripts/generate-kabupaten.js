const fs = require('node:fs');
const path = require('node:path');

const sourceUrl = 'https://cdn.jsdelivr.net/npm/daftar-wilayah-indonesia@5.0.2/dist/index.mjs';

async function generate() {
  const response = await fetch(sourceUrl);
  if (!response.ok) throw new Error(`Dataset download failed: HTTP ${response.status}`);

  const source = await response.text();
  const moduleUrl = `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
  const { kabupaten } = await import(moduleUrl);
  const names = kabupaten().map(({ nama }) => nama);

  if (names.length !== 514 || new Set(names).size !== 514) {
    throw new Error(`Expected 514 unique kabupaten/kota names, received ${names.length}`);
  }

  const outputPath = path.join(__dirname, '..', 'public', 'data', 'kabupaten.json');
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${JSON.stringify(names, null, 2)}\n`);
  console.log(`Generated ${names.length} kabupaten/kota in ${outputPath}`);
}

generate().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
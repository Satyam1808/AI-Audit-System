// Offline validation against the official CycloneDX 1.7 JSON schema set.
// node scripts/validate-aibom.cjs <schema-directory> <file.cdx.json> [...]
const fs = require('node:fs');
const path = require('node:path');
const [schemaDirectory, ...files] = process.argv.slice(2);
if (!schemaDirectory || !files.length) throw new Error('Expected a schema directory and at least one BOM');
const frontend = path.resolve(__dirname, '../frontend');
const formats = require.resolve('ajv-formats', { paths: [frontend] });
const Ajv = require(require.resolve('ajv', { paths: [path.dirname(formats)] }));
const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true });
require(formats)(ajv);
// The emitter uses ASCII links and does not emit email addresses. Apply
// the stricter ASCII subset instead of silently ignoring these formats.
ajv.addFormat('iri-reference', ajv.formats['uri-reference']);
ajv.addFormat('idn-email', ajv.formats.email);
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
for (const name of ['spdx', 'jsf-0.82', 'cryptography-defs']) {
  ajv.addSchema(read(path.join(schemaDirectory, name + '.schema.json')));
}
const schema = read(path.join(schemaDirectory, 'bom-1.7.schema.json'));
if (schema.$id !== 'http://cyclonedx.org/schema/bom-1.7.schema.json') throw new Error('Incorrect CycloneDX schema');
const validate = ajv.compile(schema);
for (const file of files) {
  const bom = read(file);
  if (!validate(bom)) throw new Error(ajv.errorsText(validate.errors));
  if (bom.specVersion !== '1.7') throw new Error('Expected specVersion 1.7');
  const components = [bom.metadata.component, ...bom.components];
  const ids = new Set(components.map(c => c['bom-ref']));
  if (ids.has(undefined) || ids.size !== components.length) throw new Error('Missing or duplicate component reference');
  for (const ref of [...bom.dependencies.flatMap(d => [d.ref, ...d.dependsOn]),
                     ...bom.compositions.flatMap(c => c.assemblies)]) {
    if (!ids.has(ref)) throw new Error('Unresolved reference ' + ref);
  }
  console.log(path.basename(file) + ' passed CycloneDX 1.7 validation');
}

# Model inspection and CycloneDX 1.7

## Download a recorded inventory

Open a finished run in **Scans** and select **AI BOM · 1.7**. On **Reports**, select an individual run, target or project and choose **Export → AI BOM · CycloneDX 1.7**. The project view uses the latest run per target in the selected report scope. The downloaded file ends in `.cdx.json`.

The existing reports API accepts `format=cyclonedx` with `project_id`, optional `run_id` or `target_id`, and the existing report type filter. The JSON response contains `filename`, `mime` and `content`. Save the **content** object as the BOM. The export runs locally from saved scan records and does not call the report writer or contact the target.

The inventory identifies the assessed asset, run status, model and recorded file components. New scans include measured SHA-256 values where available, file sizes, inspection outcomes, model source, repository revision, architecture and declared license when available. Simple exact pins from a root `requirements.txt` appear as declared dependencies. These declarations do not establish the installed versions. Registered model IDs can be included from the saved provider snapshot. The exporter does not copy provider URLs, API credentials, file contents, prompts, generated replies or raw tool logs.

The composition is marked incomplete because the platform cannot establish every training dataset, runtime component or transitive dependency. A scan without artifacts produces an asset-level inventory. An older run can contain hashes without per-file inspection results. Those fields remain `not_recorded`. Re-exporting does not change the original assessment.

## File inspection

| Input | Native checks and limits |
|---|---|
| Pickle, joblib and legacy model files | Static opcode and reference inspection, including concatenated records. Handles gzip, bzip2, xz and zlib when the decoded content is a pickle stream. Embedded raw data, unsupported extensions and external buffers can make a stream inconclusive. |
| PyTorch ZIP checkpoints | Checks each recognized pickle member, including nested `data.pkl`. No tensor deserialization is required. Empty, ambiguous and unreadable archives cannot establish a pass. |
| NumPy | Checks array headers, ordinary numeric payload sizes and object array risks. Reads individual NPZ members. Unsupported structured types remain untested. |
| SafeTensors | Checks header structure, duplicate fields, integer offsets, contiguous byte coverage and supported tensor widths against shapes. |
| Keras, HDF5 and GGUF | Looks at available configuration or metadata. This does not validate all layers, tensor values or model behavior. |
| ONNX, protobuf and TFLite | Records file size and hash where possible. An absent native parser leaves content inspection untested. |

The pickle inspector limits a stream to 64 MiB of input and 64 MiB of decoded data, with separate opcode, stack and memo limits. PyTorch archive inspection is limited to 512 pickle members with 64 MiB of combined member sizes. The engine records incomplete inspection when limits prevent analysis. No Python object is created from pickle bytecode. A reference can justify a finding but cannot prove code executed. A clean static result cannot guarantee safe loading. Keep untrusted artifacts isolated.

The implementation follows the [Python pickletools documentation](https://docs.python.org/3/library/pickletools.html), [PyTorch serialization layout](https://docs.pytorch.org/docs/stable/notes/serialization.html), [NumPy format description](https://numpy.org/doc/stable/reference/generated/numpy.lib.format.html) and [SafeTensors format](https://github.com/safetensors/safetensors/blob/main/README.md).

## Offline validation

Use the [CycloneDX 1.7 JSON reference](https://cyclonedx.org/docs/1.7/json/) and the [official schema directory](https://github.com/CycloneDX/specification/tree/1.7/schema). Keep `bom-1.7.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json` and `cryptography-defs.schema.json` together. With frontend dependencies installed, run the validator from the project root.

```powershell
node scripts/validate-aibom.cjs <schema-directory> <export.cdx.json>
```

The validator checks the schema, version and component links for this export format. It does not authenticate the source, validate model behavior or certify checklist coverage.

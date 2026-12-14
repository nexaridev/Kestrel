# Inspection and preview update

Electron uses neutral graphite surfaces, ordered Explorer groups and collapsible sections. Slice big blocks requests eight-instruction display segments; simple chains stagger while all original edge targets remain intact.

Image inspection streams SHA-256. Above 64 MiB, original image entries are file-backed and full PNG/JPEG container enumeration is skipped with an inspector note. Header dimensions and available metadata remain accessible. Preview runs in the existing CLI child process, outputs at most 2048 by 2048 pixels, and accepts images up to 128 MP. The renderer supports preview zoom and original-coordinate crop requests. Cropping PNG still requires decoding the source in the worker; this is not a tiled decoder. Larger images retain header inspection but skip raster previews. Metadata editing/export retains its separate limits.

CLI: `image-preview FILE --module NAME --container image --output NEW.png --crop LEFT TOP RIGHT BOTTOM`.

Built-in static plugins: `deobfuscate FILE` reports PyArmor, pyminifier and Nuitka markers (heuristic evidence, not proof). Literal base64.b64decode and zlib.decompress expressions are decoded with bounded input/output/depth. Nothing is evaluated or executed. Runtime PyArmor payload decryption and general semantic deobfuscation are not implemented. Nuitka is a compiler marker, not a supported decryption format.

Validation: 284 Python tests, frontend production build, and an actual 7679 by 11146 grayscale PNG padded over 64 MiB successfully previewed at 1411 by 2048. Originals are unchanged.

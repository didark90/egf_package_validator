# EGF Package Validator

Check an Educational Game Format (`.egf`) package against [EGF 1.0](https://www.egf-format.org/specifications/1.0/) or [EGF 1.1.1](https://www.egf-format.org/specifications/1.1.1/). The validator checks the ZIP structure, XML files, metadata, scenes, file references and media. It does not run the game.

## Requirements

- PHP 8.0 or later. Enable ZIP, SimpleXML and zlib for extended checks.
- FFmpeg and FFprobe on the system `PATH`, `proc_open` enabled and a writable temporary directory for media decoding.
- Some EGF 1.0 files also require `iconv`.

## Command line

Extract the ZIP and open the `EGF-Package-Validator` folder. Replace `game.egf` with the path to your package.

```sh
php validate.php --extended game.egf
```

Use `--json` to save a report.

```sh
php validate.php --extended --json game.egf > report.json
```

By default, the validator uses extended mode when available. Otherwise, it runs partial checks. You can also select partial checks with `--limited`. **Only extended mode can return `valid`.**

## Web interface

From the same folder, start a local server.

```sh
php -d upload_max_filesize=100M -d post_max_size=110M -S 127.0.0.1:8080
```

Open [localhost](http://127.0.0.1:8080/), select an `.egf` file up to 100 MiB and click **Check package**. Choose **Download JSON report** to save the results.

## Results

| Status | Exit code | Meaning |
|---|---:|---|
| `valid` | 0 | All required checks passed. |
| `invalid` | 1 | The validator found at least one error in the package. |
| `incomplete` | 2 | Some checks could not run. Review the report before using the package. |
| No verdict | 3 | The command failed. Check the arguments and error message. |

## Source

The original source code was downloaded from [directory.yvisherve.net](https://directory.yvisherve.net/egf_package_validator.zip).
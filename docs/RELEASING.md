# Releases

How to check a download, and how a release is made.

## Verify a download

Releases from 0.8.0 on include `SHA256SUMS`, an SBOM (`kaiken-<version>.cdx.json`,
CycloneDX) and GitHub attestations. 0.7.0 had none of these. The latest published
tag is v0.8.0.

Download the files of one release into an empty folder and run, for example for 0.8.0:

```bash
gh release download v0.8.0 --repo GotiqLab/kaiken
sha256sum --check SHA256SUMS
gh attestation verify kaiken-0.8.0-py3-none-any.whl \
  --repo GotiqLab/kaiken \
  --signer-workflow GotiqLab/kaiken/.github/workflows/release.yml \
  --source-ref refs/tags/v0.8.0
```

- The checksum shows that the file was not damaged. It does not show who made it,
  because someone who can replace the file can replace `SHA256SUMS` too.
- The attestation shows that this repository's release workflow built exactly this file
  from the tag. It needs a recent [GitHub CLI](https://cli.github.com/).
- Keep `--source-ref`. Test builds from `main` are attested too, and this option rejects
  them.
- Add `--predicate-type https://cyclonedx.org/bom` to check the SBOM attestation.

An attestation says where a file came from. It does not say that the code has no bugs.

Then install the file you checked:

```bash
uv tool install "kaiken[mcp] @ file:///full/path/kaiken-0.8.0-py3-none-any.whl"
```

Kaiken is not on PyPI. A package with that name there is not from this project until this
page says so.

## Version policy

- Versions are `0.MINOR.PATCH` during the alpha.
- `MINOR` goes up when a command, a tool, a gate or a safety rule changes.
- `PATCH` goes up for fixes that do not change how you use Kaiken.
- A published version is never replaced. A bad release gets a new patch version.

## Make a release

1. Set the version in `pyproject.toml` and `src/kaiken/__init__.py`, run `uv lock`, and
   put the date in `CHANGELOG.md`. Change the version on this page and in the install
   commands of `README.md` and `docs/REFERENCE.md`. A test compares them.
2. Wait for green CI on `main`. Run the `Soak` workflow when `store.py` changed.
3. Run the `Release` workflow by hand with `dry-run`. It does everything except the
   release.
4. Push the tag: `git tag v0.8.0 && git push origin v0.8.0`. The workflow stops when the
   tag and the version differ.
5. Read the draft release, write the notes and publish it.

The workflow runs the tests, builds the wheel and the sdist twice and compares them,
installs each one in an empty environment, writes the checksums and the SBOM, signs the
attestations, and then verifies them the way a user would. A changed file must fail that
check. The job that builds has no signing rights, and actions are pinned to a commit.

## PyPI

Nothing is published yet. The workflow is ready, but PyPI only accepts it after the
project owner registers a trusted publisher. No token is stored in GitHub.

1. On [test.pypi.org](https://test.pypi.org/manage/account/publishing/) add a pending
   publisher: project `kaiken`, owner `GotiqLab`, repository `kaiken`, workflow
   `release.yml`, environment `testpypi`.
2. Run the `Release` workflow by hand with `testpypi`, then install that version from
   TestPyPI to check it.
3. Add the same pending publisher on [pypi.org](https://pypi.org/manage/account/publishing/)
   with environment `pypi`.
4. In the repository settings, add yourself as a required reviewer of the `pypi`
   environment and set the variable `PYPI_PUBLISH` to `true`. The next version tag then
   publishes after your approval.

A pending publisher does not reserve the name. The first upload does.

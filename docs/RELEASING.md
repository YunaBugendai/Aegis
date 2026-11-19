# Publishing a preview release

The release workflow is designed to publish only after all checks and packaging steps pass. It can be started from the GitHub website; no local Git commands are required.

1. Confirm the release changes are on `main`.
2. Open the repository's **Actions** tab and choose **Release**.
3. Select **Run workflow**, choose branch `main`, and enter version `0.2.0` (without the leading `v`).
4. GitHub Actions runs the test suite on Python 3.11, 3.12, 3.13 and 3.14, Ruff, mypy, builds the wheel and source archive, verifies the report templates in the wheel, and then creates the `v0.2.0` **pre-release** with the built files attached.

The workflow checks that the requested version matches `pyproject.toml`. If any validation or build step fails, the publish job does not run and no GitHub Release is created.

A tag push such as `v0.2.0` also triggers the same release workflow.

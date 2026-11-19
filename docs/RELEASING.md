# Publishing a preview release

Releases are created automatically only after the tagged commit passes the full release workflow.

1. Merge the reviewed PR into `main` after its CI checks pass.
2. In your local Aegis clone, update the main branch:
   ```powershell
   git switch main
   git pull
   ```
3. Create and push the version tag:
   ```powershell
   git tag -a v0.1.0 -m "Aegis v0.1.0"
   git push origin v0.1.0
   ```
4. GitHub Actions runs tests on Python 3.11 and 3.12, runs Ruff and mypy, builds the wheel and source archive, checks the report template, and then creates a **pre-release** with the built files attached.

If any validation or build step fails, the publish job does not run and no GitHub Release is created. Do not create the tag from the unmerged feature branch: the release should be cut from `main`.

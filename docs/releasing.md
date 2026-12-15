# Making a release

For the maintainer. A tag such as `v0.9.0` starts `.github/workflows/release.yml`, which builds, tests and signs
everything and makes a **draft**. Nothing is public until you publish the draft.

## The release key

**This key signs only the `SHA256SUMS` of releases, never a baseline.** Use another key for your own baselines.

Make it once, on a computer that you trust, with a `fim` that you have built yourself:

```
fim keygen --out fim-release.key
```

Choose a long random passphrase.

**The two secrets are set only as environment secrets of the environment `release`, never as repository secrets.**
A repository secret can be read by a workflow on any branch. The environment can be used only by tags `vX.Y.Z`,
and only the job *Sign* uses it. Make the environment first, with this rule (under *Settings*, *Environments*,
*Deployment branches and tags*: *Selected branches and tags*, a rule of type *Tag* with the pattern `v*.*.*`, and
no branch), and under *Deployment protection rules* tick *Required reviewers* and add yourself. Leave *Prevent
self-review* off if you are the only maintainer, or no release could be signed. Then set the secrets in it. The second command asks for the passphrase, so that it does not end up
in the history of your shell:

```
gh secret set FIM_RELEASE_KEY --env release < fim-release.key
gh secret set FIM_RELEASE_PASSPHRASE --env release
```

Check with `gh secret list` that the repository itself has no secrets of these names.

Keep a copy of `fim-release.key` and the passphrase offline, in two different places. GitHub does not show secrets
again, and a lost key cannot be recovered.

Commit the public key as `docs/fim-release.pub`, and put its fingerprint into README.md, SECURITY.md and
docs/verify-download.md. `scripts/check-release-key.sh` prints it and checks those three, also in CI.

## Steps

1. Set the version in `CMakeLists.txt`, update the documents, and merge to `main` when CI has passed. Run the
   workflow *Release build* by hand if the pull request did not.
2. Tag that commit, and push the tag:

   ```
   git tag -a v0.9.0 -m "FIM 0.9.0"
   git push origin v0.9.0
   ```

3. Wait for the workflow *Release*, and approve the job *Sign* when it asks (*Review deployments*). Approve it only
   for a tag that you pushed yourself. It stops if the tag is not the version, is not on `main`, if any test fails, if
   a program needs an unexpected library, or if the secret key is not the published one.
4. Open the draft. It must have four archives, `SHA256SUMS`, `SHA256SUMS.sig` and `fim-release.pub`.
5. Follow [verify-download.md](verify-download.md) with these files, on a computer other than GitHub's.
6. Start the program once on Windows and once on macOS. Only there do the warnings appear.
7. Publish the draft.

If something is wrong, delete the draft, correct it and use a new version number. Do not move a tag that others may
have seen.

## What protects the secrets

- They are secrets of the environment `release`, which only tags `vX.Y.Z` may use, and only the job *Sign* uses
  it. The environment requires a reviewer, so the job waits until you approve it. Within that job only one step,
  *Sign SHA256SUMS*, can see them. The jobs that build and test cannot.
- The key is written to a directory that only this user can read, and deleted as soon as it has been used.
- The passphrase goes to `fim` through `--passphrase-env`. Neither secret is ever an argument or printed.
- Pull requests get no secrets. They rehearse `scripts/sign-release.sh` with a key that is thrown away.
- Every action is pinned to a commit.

The workflow starts only for tags `vX.Y.Z` and cannot be started by hand. Anyone who can push such a tag, or
change the workflow on `main` and tag that, can start it, but the key is used only once you approve the job *Sign*.
Look at what the tag points to before you do. A ruleset that lets only you make tags `v*` also keeps others from
starting it. Whoever controls your GitHub account can still do both.

## If the key is lost or stolen

Make a new one, replace the secrets, `docs/fim-release.pub` and the fingerprints, and say in the next release that
and why the key has changed. If it was stolen, also delete the releases that you did not make, and publish a
security advisory. FIM has no list of revoked keys, so users have to replace the old key themselves.

## Attestations

The job *Attest the build* is skipped while the repository is private, because GitHub offers attestations only to
public repositories (or with Enterprise Cloud). It runs by itself from the first release after the repository has
become public. Nothing has to be changed. Older releases do not get one.

## How the programs are built

| System | Build | May need at run time |
| --- | --- | --- |
| Linux | In an Alpine container, static, with musl | Nothing |
| Windows | Static OpenSSL from vcpkg, static C runtime | DLLs that are part of Windows |
| macOS | Both architectures in one file, static OpenSSL, for macOS 11 or later | `libSystem`, which has no static version |

`scripts/check-dependencies.sh` checks the last column. The version of OpenSSL is in `scripts/build-openssl.sh`
(with the digest of the archive) and in `vcpkg.json`. **Change both together**, and release again when OpenSSL
corrects an error that affects FIM, because the programs contain their own copy.

To build the Linux program yourself, with Docker:

```
docker run --rm -v "$PWD:$PWD" -w "$PWD" alpine:3.24 scripts/build-linux-release.sh "$(id -u):$(id -g)"
scripts/check-dependencies.sh linux build/release-static/fim
```

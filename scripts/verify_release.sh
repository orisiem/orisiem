#!/usr/bin/env bash
# Verifica artefatos baixados de uma release do ORI SIEM.
# Uso: ./scripts/verify_release.sh <diretório-com-dist> [vX.Y.Z]
# 1) SHA256SUMS confere; 2) se cosign estiver instalado e houver
#    bundles .bundle, verifica a assinatura keyless Sigstore contra a
#    identidade do workflow de release do repositório oficial.
set -euo pipefail
dir="${1:?uso: verify_release.sh <diretório> [vX.Y.Z]}"
tag="${2:-}"
cd "$dir"

echo "==> Checksums SHA-256"
sha256sum -c SHA256SUMS

shopt -s nullglob
bundles=(*.bundle)
if [[ ${#bundles[@]} -eq 0 ]]; then
  echo "ERRO: nenhum bundle de assinatura (.bundle); release não verificada." >&2
  exit 1
fi
if ! command -v cosign >/dev/null 2>&1; then
  echo "ERRO: cosign ausente; instale para verificar as assinaturas." >&2
  exit 1
fi

identity='^https://github\.com/orisiem/orisiem/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
if [[ -n "$tag" ]]; then
  identity="https://github.com/orisiem/orisiem/.github/workflows/release.yml@refs/tags/${tag}"
fi
echo "==> Assinaturas cosign (keyless, identidade: $identity)"
for bundle in "${bundles[@]}"; do
  artifact="${bundle%.bundle}"
  if [[ "$tag" != "" ]]; then
    cosign verify-blob --bundle "$bundle" \
      --certificate-identity "$identity" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "$artifact"
  else
    cosign verify-blob --bundle "$bundle" \
      --certificate-identity-regexp "$identity" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "$artifact"
  fi
done
echo "RELEASE VERIFICADA"

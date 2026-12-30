#!/usr/bin/env bash
# Actualiza PyChat en un servidor donde corre como servicio, con copia antes y vuelta atrás.
#   bash actualizar.sh          pasa a la última versión de main
#   bash actualizar.sh volver   regresa a la versión de antes
# Los usuarios, los archivos subidos y los registros no se tocan. Los chats abiertos se cierran.
set -euo pipefail
DIR="${PICHAT_DIR:-$HOME/repos_potesdev/Pichat}"
SERVICIO="${PICHAT_SERVICIO:-pichat}"
PUERTO="${PICHAT_PUERTO:-8090}"
AJUSTES="${PICHAT_AJUSTES:-/etc/paso0}"
COPIAS="${PICHAT_COPIAS:-$HOME/respaldos-pichat}"
PY="$DIR/vnev/bin/python"
cd "$DIR"

sirve() {
  for _ in $(seq 20); do
    [ "$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$PUERTO/login")" = 200 ] && return 0
    sleep 1
  done
  return 1
}
regresar() {  # --keep se detiene, sin dañar nada, si alguien cambió un archivo del repo
  git reset -q --keep "$1"
  sudo systemctl restart "$SERVICIO"
  sirve
}

# Todo va en una función: git puede cambiar este mismo archivo mientras corre
principal() {
[ "$(git branch --show-current)" = main ] || { echo "El repo no está en main. No cambié nada."; exit 1; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "Hay cambios sin guardar en el código. No cambié nada:"; git status --short --untracked-files=no; exit 1; }
sudo -v

if [ "${1:-}" = volver ]; then
  [ -f "$COPIAS/ultima-version" ] || { echo "No hay una versión anterior guardada."; exit 1; }
  regresar "$(cat "$COPIAS/ultima-version")" || { echo "Volví al código anterior, pero PyChat no responde. Mira: journalctl -u $SERVICIO -n 50"; exit 1; }
  echo "Listo: PyChat volvió a $(git log -1 --format='%h %s')"
  exit 0
fi

git fetch -q origin main
ANTES=$(git rev-parse HEAD)
NUEVA=$(git rev-parse origin/main)
[ "$ANTES" != "$NUEVA" ] || { echo "Ya está en la última versión."; exit 0; }
git merge-base --is-ancestor "$ANTES" "$NUEVA" || { echo "Este repo tiene commits que no están en GitHub. No cambié nada."; exit 1; }

umask 077
COPIA="$COPIAS/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$COPIA"
tar czf "$COPIA/archivos.tar.gz" cuarentena logs
sudo tar czf - -C "$AJUSTES" pichat-usuarios.json pichat.env > "$COPIA/usuarios-y-ajustes.tar.gz"
echo "$ANTES" > "$COPIA/version"
echo "$ANTES" > "$COPIAS/ultima-version"
echo "Copia lista en $COPIA"

git merge -q --ff-only "$NUEVA"
bien=si
if ! git diff --quiet "$ANTES" "$NUEVA" -- requirements.txt; then "$PY" -m pip install -q -r requirements.txt || bien=no; fi
if [ $bien = si ]; then "$PY" -m unittest tests.test_salas > "$COPIA/pruebas.txt" 2>&1 || bien=no; fi
if [ $bien = si ]; then sudo systemctl restart "$SERVICIO" && sirve || bien=no; fi
if [ $bien = no ]; then
  echo "La versión nueva falló. Regreso a la de antes..."
  regresar "$ANTES" && echo "PyChat sigue con la versión anterior." || echo "Tampoco responde la anterior. Mira: journalctl -u $SERVICIO -n 50"
  echo "Detalle de las pruebas: $COPIA/pruebas.txt"
  exit 1
fi
echo "Listo: PyChat quedó en $(git log -1 --format='%h %s')"
echo "Para volver atrás: bash $DIR/herramientas/actualizar.sh volver  (si ya no está, git -C $DIR show $NUEVA:herramientas/actualizar.sh)"
}
principal "$@"; exit

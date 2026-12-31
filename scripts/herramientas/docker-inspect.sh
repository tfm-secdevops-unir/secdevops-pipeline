# Usuario con el que arranca la imagen y versión del entorno (Node, PHP o Python).
contenedor=
docker inspect "$IMAGEN" > informes/docker-inspect.json

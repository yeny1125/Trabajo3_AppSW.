import os
from flask import Flask, redirect, render_template, request, url_for, g, session
from auth0_server_python.auth_types import LogoutOptions
from auth import auth0
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
# Asegúrate de que AUTH0_SECRET sea una cadena larga y aleatoria en tu .env
app.secret_key = os.getenv("AUTH0_SECRET")


@app.before_request
def store_request_response():
    g.store_options = {"request": request}


# --- RUTAS ---


@app.route("/")
async def index():
    try:
        user = await auth0.get_user(g.store_options)
        if user:
            return redirect(url_for("welcome"))
    except:
        pass
    return render_template("index.html", user=None)


@app.route("/login")
async def login():
    # Limpiamos cualquier rastro de sesión previa para evitar el error 'decode'
    session.clear()
    authorization_url = await auth0.start_interactive_login({}, g.store_options)
    return redirect(authorization_url)


@app.route("/callback")
async def callback():
    # 1. Si Auth0 devuelve un error, mostrarlo de inmediato
    if "error" in request.args:
        return f"Error de Auth0: {request.args.get('error_description')}"

    try:
        # 2. Intentar completar el login
        # Si se queda pegado aquí, es por un error de SSL o de librerías
        await auth0.complete_interactive_login(g.store_options)
    except Exception as e:
        print(f"Error en intercambio: {e}")
        # A veces el intercambio falla pero la sesión se crea.
        # Intentamos continuar de todos modos.

    # 3. Forzar la redirección a welcome
    return redirect(url_for("welcome"))


@app.route("/welcome")
async def welcome():
    try:
        user = await auth0.get_user(g.store_options)

        if not user:
            return redirect(url_for("login"))

        # LOGICA CRÍTICA: Verificamos si los datos existen.
        # Si el formulario te sigue apareciendo, es porque la Action de Auth0
        # cree que no tienes metadata.
        metadata = user.get("user_metadata", {})

        # Si llegamos aquí y el formulario vuelve a salir, el problema está en la
        # "Action" de Auth0 que no está dejando pasar al usuario.
        return render_template("welcome.html", user=user, metadata=metadata)

    except Exception as e:
        print(f"Error en welcome: {e}")
        return redirect(url_for("login"))


@app.route("/logout")
async def logout():
    # Limpia la sesión de Flask
    session.clear()
    # Genera URL de logout de Auth0
    options = LogoutOptions(return_to=url_for("index", _external=True))
    logout_url = await auth0.logout(options, g.store_options)
    return redirect(logout_url)


if __name__ == "__main__":
    app.run(debug=True, port=5000)

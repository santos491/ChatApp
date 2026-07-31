#!/usr/bin/env python
"""Crea o promueve un administrador usando el mismo hashing seguro de la aplicación."""

import argparse
import getpass
import re

from database_manager import DatabaseManager


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("username", help="Nombre del administrador")
    args = parser.parse_args()
    username = args.username.strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", username):
        raise SystemExit("Nombre de usuario inválido.")

    db = DatabaseManager()
    existing = db.get_user(username)
    if existing:
        if existing["role"] != "admin":
            db.update_user_role(username, "admin")
        print("Administrador actualizado correctamente.")
        return

    password = getpass.getpass("Contraseña (mínimo 12 caracteres): ")
    confirmation = getpass.getpass("Confirmar contraseña: ")
    if password != confirmation or len(password) < 12:
        raise SystemExit("Las contraseñas no coinciden o son demasiado cortas.")
    categories = sum(
        bool(re.search(pattern, password))
        for pattern in (r"[A-Z]", r"[a-z]", r"\d", r"[^A-Za-z0-9]")
    )
    if categories < 3:
        raise SystemExit("La contraseña no cumple la complejidad mínima.")
    if not db.register_user(
        username,
        password,
        role="admin",
        email_verified=True,
    ):
        raise SystemExit("No fue posible crear el administrador.")
    print("Administrador creado correctamente.")


if __name__ == "__main__":
    main()

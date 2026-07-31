#!/usr/bin/env python
"""
Script para crear o actualizar usuarios directamente en la BD.
Uso: python create_user.py <username> <password> [--role admin|user]
Ejemplo: python create_user.py fluxi anthem115 --role admin
"""
import argparse
import sys
from database_manager import DatabaseManager


def main() -> None:
    parser = argparse.ArgumentParser(description="Crear o actualizar un usuario.")
    parser.add_argument("username", help="Nombre de usuario (mín. 3 chars)")
    parser.add_argument("password", help="Contraseña (mín. 8 chars)")
    parser.add_argument("--role", choices=["user", "admin"], default="user",
                        help="Rol del usuario (default: user)")
    args = parser.parse_args()

    username = args.username.strip().lower()
    password = args.password
    role     = args.role

    if len(username) < 3:
        sys.exit("❌ Username demasiado corto (mín. 3 caracteres).")
    if len(password) < 8:
        sys.exit("❌ Contraseña demasiado corta (mín. 8 caracteres).")

    db = DatabaseManager()
    existing = db.get_user(username)

    if existing:
        # Actualizar rol y contraseña del usuario existente
        db.update_user_role(username, role)
        db.update_user_password(username, password)
        print(f"✅ Usuario '{username}' actualizado → rol '{role}'.")
    else:
        ok = db.register_user(
            username=username,
            password=password,
            role=role,
            email_verified=True,
        )
        if ok:
            print(f"✅ Usuario '{username}' creado con rol '{role}'.")
        else:
            sys.exit(f"❌ No se pudo crear '{username}' (¿ya existe?).")


if __name__ == "__main__":
    main()

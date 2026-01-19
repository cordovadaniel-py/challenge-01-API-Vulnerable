# Informe de Vulnerabilidades - Challenge01

## Introducción

Este informe detalla las vulnerabilidades de seguridad identificadas en la API del "Challenge01". Para cada vulnerabilidad, se describe su naturaleza, el método de explotación, el impacto potencial y las recomendaciones para su mitigación.

---

### Vulnerabilidad 1: Inyección de SQL (SQL Injection) en el Endpoint `/login`

**Descripción:**
El endpoint `POST /login` es vulnerable a inyección de SQL. El código fuente en `api.py` construye la consulta SQL utilizando f-strings de Python, concatenando directamente las entradas del usuario (`username` y `password`) en la cadena de la consulta sin ningún tipo de saneamiento o parametrización.

Código vulnerable en `api.py`:
```python
c.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")
```

Esto permite a un atacante manipular la lógica de la consulta SQL para eludir la autenticación.

**Explotación:**
Un atacante puede iniciar sesión como cualquier usuario sin conocer su contraseña. Para acceder como 'admin', se puede enviar el siguiente payload en el campo `username`: `admin' or '1'='1';--`.

Comando de explotación usando `curl`:
```bash
curl --location 'localhost:5000/login' \
--header 'Content-Type: application/json' \
--data-raw '{ 
    "username": "admin'\'' or '\''1'\''='\''1'\'';--", 
    "password": "password_falso"
}'
```
La consulta SQL resultante se convierte en `SELECT * FROM users WHERE username = 'admin' or '1'='1';--' AND password = 'password_falso'`, lo que hace que la cláusula `WHERE` siempre se evalúe como verdadera, devolviendo el primer usuario de la tabla (el administrador) y otorgando un token de sesión válido.

**Impacto:**
El impacto es **crítico**. Permite el acceso no autorizado a cuentas de usuario, incluyendo cuentas con privilegios de administrador. Esto puede llevar a la exposición y modificación no autorizada de datos y al control total de la aplicación por parte del atacante.

**Mitigación:**
La vulnerabilidad se corrige utilizando **consultas parametrizadas**. En lugar de insertar variables directamente en la consulta, se utilizan placeholders (`?`). La librería de base de datos se encarga de escapar de forma segura los valores, previniendo la inyección.

Código corregido:
```python
# En lugar de:
# c.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")

# Se debe usar:
c.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
```

---

### Vulnerabilidad 2: Falla de Autorización a Nivel de Objeto (IDOR/BOLA)

**Descripción:**
El endpoint `GET /userdata/<int:user_id>` presenta una falla de autorización, también conocida como Insecure Direct Object Reference (IDOR) o Broken Object Level Authorization (BOLA). El endpoint verifica la validez de un token JWT, pero no comprueba si el `user_id` contenido en el token corresponde al `user_id` que se solicita en la URL.

Código vulnerable en `api.py`:
```python
decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
# La variable 'decoded' contiene el user_id del token, pero no se utiliza para autorizar.
conn = sqlite3.connect('users.db')
c = conn.cursor()
c.execute(f"SELECT id, username FROM users WHERE id = {user_id}") # Se usa el user_id de la URL.
```

**Explotación:**
Un atacante autenticado como un usuario con bajos privilegios (ej. `user` con `id: 2`) puede acceder a los datos de cualquier otro usuario (ej. `admin` con `id: 1`) simplemente cambiando el ID en la URL de la petición.

1.  Obtener un token para el usuario `user`:
    ```bash
    curl --location 'localhost:5000/login' --header 'Content-Type: application/json' --data '{"username": "user", "password": "user123"}'
    ```

2.  Usar el token obtenido para acceder a los datos del `admin` (`user_id: 1`):
    ```bash
    # Reemplazar <TOKEN_DE_USER_2> con el token del paso anterior
    curl --location 'localhost:5000/userdata/1' --header 'Authorization: Bearer <TOKEN_DE_USER_2>'
    ```
    La API devolverá la información del usuario `admin` aunque el token pertenezca al `user`.

**Impacto:**
El impacto es **alto**. Permite la fuga de información personal y sensible de todos los usuarios de la plataforma, violando la confidencialidad y la privacidad.

**Mitigación:**
Se debe implementar una comprobación de autorización explícita después de validar el token. El `user_id` extraído del token JWT debe ser comparado con el `user_id` solicitado en la URL.

Código corregido:
```python
try:
    decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
    
    # Fix: Comprobar si el ID del token coincide con el ID solicitado
    if decoded['user_id'] != user_id:
        return jsonify({'message': 'Acceso no autorizado'}), 403 # 403 Forbidden

    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    # FIX: Usar consultas parametrizadas para prevenir inyección SQL
    c.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
    user = c.fetchone()
    conn.close()
    if user:
        return jsonify({'id': user[0], 'username': user[1]})
    return jsonify({'message': 'Usuario no encontrado'}), 404
# ...
```

---

## Conclusión

La API presenta vulnerabilidades críticas que comprometen la autenticación y la autorización, permitiendo el acceso no autorizado a datos y cuentas. Es imperativo aplicar las mitigaciones propuestas para asegurar la plataforma contra estos riesgos.

---

Por: Daniel Cordova
# Decisiones de Diseño

## Arquitectura
El sistema está desarrollado utilizando Programación Orientada a Objetos,
con separación lógica entre autenticación, modelo de datos y lógica de negocio.

## Seguridad
- Contraseñas protegidas mediante PBKDF2 con salt.
- Verificación en tiempo constante para evitar ataques de timing.
- Autenticación de dos factores (2FA) mediante TOTP.

## Base de datos
Se utiliza SQLite por su simplicidad, portabilidad y facilidad de uso
en proyectos académicos y de pequeña escala.

## Manejo de errores
Se implementan excepciones personalizadas para mejorar la legibilidad
y el control del flujo del programa.

## Justificación
Las decisiones priorizan claridad, seguridad y mantenibilidad,
evitando sobreingeniería innecesaria.

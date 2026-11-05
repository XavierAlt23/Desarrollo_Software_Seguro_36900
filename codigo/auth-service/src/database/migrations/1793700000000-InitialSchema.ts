import type { MigrationInterface, QueryRunner } from 'typeorm';

/*
 * Esquema inicial de AUTH: users, roles y user_roles (relación N:M).
 *
 * Reemplaza a `synchronize: true`. Cualquier cambio posterior del
 * modelo debe entrar como una migración nueva.
 *
 * Restricciones de integridad relevantes:
 *  - user_roles.id es la clave primaria de la asignación
 *  - UNIQUE (user_id, role_id): no se duplica una asignación
 *  - FK a users y roles con ON DELETE CASCADE
 *  - username, email, cédula y teléfono únicos
 */
export class InitialSchema1793700000000 implements MigrationInterface {
  name = 'InitialSchema1793700000000';

  private schema(queryRunner: QueryRunner): string {
    const configured = (queryRunner.connection.options as { schema?: string })
      .schema;
    // El esquema se valida con una expresión regular en la configuración.
    return `"${configured ?? 'public'}"`;
  }

  public async up(queryRunner: QueryRunner): Promise<void> {
    const s = this.schema(queryRunner);

    await queryRunner.query(`CREATE SCHEMA IF NOT EXISTS ${s}`);

    await queryRunner.query(`
      CREATE TABLE ${s}."roles" (
        "id" uuid NOT NULL DEFAULT gen_random_uuid(),
        "rol" character varying(50) NOT NULL,
        "descripcion" character varying(255),
        "estado" boolean NOT NULL DEFAULT true,
        "version" integer NOT NULL,
        "fecha_creacion" TIMESTAMP NOT NULL DEFAULT now(),
        "fecha_actualizacion" TIMESTAMP NOT NULL DEFAULT now(),
        "fecha_eliminacion" TIMESTAMP,
        CONSTRAINT "PK_roles" PRIMARY KEY ("id")
      )
    `);
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_roles_rol" ON ${s}."roles" ("rol")`,
    );

    await queryRunner.query(`
      CREATE TABLE ${s}."users" (
        "id" uuid NOT NULL DEFAULT gen_random_uuid(),
        "cedula" character varying(10) NOT NULL,
        "nombres" character varying(100) NOT NULL,
        "apellidos" character varying(100) NOT NULL,
        "fecha_nacimiento" date NOT NULL,
        "username" character varying(50) NOT NULL,
        "email" character varying(150) NOT NULL,
        "telefono" character varying(10) NOT NULL,
        "password" character varying(255) NOT NULL,
        "estado" boolean NOT NULL DEFAULT true,
        "token_version" integer NOT NULL DEFAULT 0,
        "version" integer NOT NULL,
        "fecha_creacion" TIMESTAMP NOT NULL DEFAULT now(),
        "fecha_actualizacion" TIMESTAMP NOT NULL DEFAULT now(),
        "fecha_eliminacion" TIMESTAMP,
        CONSTRAINT "PK_users" PRIMARY KEY ("id"),
        CONSTRAINT "CHK_users_cedula" CHECK ("cedula" ~ '^[0-9]{10}$'),
        CONSTRAINT "CHK_users_telefono" CHECK ("telefono" ~ '^[0-9]{10}$')
      )
    `);
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_users_cedula" ON ${s}."users" ("cedula")`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_users_username" ON ${s}."users" ("username")`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_users_email" ON ${s}."users" ("email")`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_users_telefono" ON ${s}."users" ("telefono")`,
    );

    await queryRunner.query(`
      CREATE TABLE ${s}."user_roles" (
        "id" uuid NOT NULL DEFAULT gen_random_uuid(),
        "user_id" uuid NOT NULL,
        "role_id" uuid NOT NULL,
        "fecha_asignacion" TIMESTAMP NOT NULL DEFAULT now(),
        "estado" boolean NOT NULL DEFAULT true,
        "version" integer NOT NULL,
        "fecha_actualizacion" TIMESTAMP NOT NULL DEFAULT now(),
        CONSTRAINT "UQ_user_roles_user_role" UNIQUE ("user_id", "role_id"),
        CONSTRAINT "PK_user_roles" PRIMARY KEY ("id")
      )
    `);
    await queryRunner.query(
      `CREATE INDEX "IDX_user_roles_user" ON ${s}."user_roles" ("user_id")`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_user_roles_role" ON ${s}."user_roles" ("role_id")`,
    );
    await queryRunner.query(`
      ALTER TABLE ${s}."user_roles"
        ADD CONSTRAINT "FK_user_roles_user" FOREIGN KEY ("user_id")
        REFERENCES ${s}."users"("id") ON DELETE CASCADE ON UPDATE NO ACTION
    `);
    await queryRunner.query(`
      ALTER TABLE ${s}."user_roles"
        ADD CONSTRAINT "FK_user_roles_role" FOREIGN KEY ("role_id")
        REFERENCES ${s}."roles"("id") ON DELETE CASCADE ON UPDATE NO ACTION
    `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    const s = this.schema(queryRunner);

    await queryRunner.query(`DROP TABLE ${s}."user_roles"`);
    await queryRunner.query(`DROP TABLE ${s}."users"`);
    await queryRunner.query(`DROP TABLE ${s}."roles"`);
  }
}

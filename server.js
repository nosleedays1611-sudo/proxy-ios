require("dotenv").config();

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const db = require("./database");

const app = express();


/* =========================================================
   CONFIG
========================================================= */

const PORT = Number(
    process.env.PORT || 3000
);

const JWT_SECRET =
    process.env.JWT_SECRET;

const ADMIN_USERNAME =
    process.env.ADMIN_USERNAME;

const ADMIN_PASSWORD =
    process.env.ADMIN_PASSWORD;

// Segredo privado compartilhado somente entre o gerador e o backend PROXY IOS.
const PROXY_IP_SYNC_SECRET = String(process.env.PROXY_IP_SYNC_SECRET || "").trim();
const syncSecretReady = PROXY_IP_SYNC_SECRET.length >= 32;


if (
    !JWT_SECRET ||
    !ADMIN_USERNAME ||
    !ADMIN_PASSWORD ||
    PROXY_IP_SYNC_SECRET.length < 32
) {

    console.error(
        "ERRO: configure JWT_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD e PROXY_IP_SYNC_SECRET (32+ caracteres) no .env."
    );

    process.exit(1);

}


/* =========================================================
   EXPRESS
========================================================= */

app.disable(
    "x-powered-by"
);

const trustProxyHops = Number(process.env.TRUST_PROXY_HOPS ?? 1);
app.set("trust proxy", Number.isInteger(trustProxyHops) && trustProxyHops >= 0 && trustProxyHops <= 5 ? trustProxyHops : 1);

app.use(
    helmet({
        contentSecurityPolicy: false
    })
);

app.use(
    express.json({
        limit: "64kb"
    })
);


/* =========================================================
   RATE LIMIT LOGIN
========================================================= */

const loginLimiter =
    rateLimit({

        windowMs:
            15 *
            60 *
            1000,

        limit: 20,

        standardHeaders: true,

        legacyHeaders: false

    });


/* =========================================================
   PLANOS
========================================================= */

const PLAN_MS = {

    "1":
        24 *
        60 *
        60 *
        1000,

    "7":
        7 *
        24 *
        60 *
        60 *
        1000,

    "30":
        30 *
        24 *
        60 *
        60 *
        1000,

    lifetime:
        null

};


/* =========================================================
   MIGRAÇÃO DO BANCO
   Adiciona bound_ipv4 sem apagar dados existentes.
========================================================= */

function hasColumn(
    table,
    column
) {

    const columns =
        db
            .prepare(
                `PRAGMA table_info(${table})`
            )
            .all();


    return columns.some(
        item =>
            item.name ===
            column
    );

}


if (
    !hasColumn(
        "keys",
        "bound_ipv4"
    )
) {

    db.exec(`
        ALTER TABLE keys
        ADD COLUMN bound_ipv4 TEXT
    `);

}


db.exec(`
    CREATE INDEX IF NOT EXISTS idx_keys_bound_ipv4
    ON keys(bound_ipv4)
`);

// Plano funcional da PROXY: basic ou advanced. Não altera a duração em plan.
if (!hasColumn("keys", "access_plan")) {
    db.exec("ALTER TABLE keys ADD COLUMN access_plan TEXT NOT NULL DEFAULT 'basic'");
}
db.exec("CREATE INDEX IF NOT EXISTS idx_keys_access_plan ON keys(access_plan)");

// Contador persistente: inclusive para keys ja existentes.
if (!hasColumn("keys", "ip_changes_used")) {
    db.exec("ALTER TABLE keys ADD COLUMN ip_changes_used INTEGER NOT NULL DEFAULT 0");
}
const IP_CHANGE_LIMIT = 10;
// Canal PRIVADO PROXY IOS <-> gerador; o segredo nunca vai ao navegador.
function syncServiceAuth(req, res, next) {
    if (!syncSecretReady) return res.status(503).json({error:"sync_service_not_configured"});
    res.set("Cache-Control", "no-store");
    const provided = String(req.headers["x-proxy-sync-secret"] || req.headers["x-remote-sync-secret"] || "");
    const expectedHash = crypto.createHash("sha256").update(PROXY_IP_SYNC_SECRET).digest();
    const providedHash = crypto.createHash("sha256").update(provided).digest();
    if (!crypto.timingSafeEqual(expectedHash,providedHash)) {
        return res.status(401).json({error:"unauthorized"});
    }
    next();
}
function ipUsage(row) {
    const used = Math.min(IP_CHANGE_LIMIT,Math.max(0,Number(row.ip_changes_used||0)));
    return {used, remaining:IP_CHANGE_LIMIT-used, limit:IP_CHANGE_LIMIT};
}


/* =========================================================
   AUTH ADMIN
========================================================= */

function adminAuth(
    req,
    res,
    next
) {

    const header =
        req.headers.authorization ||
        "";

    const token =
        header.startsWith(
            "Bearer "
        )
            ?
            header.slice(7)
            :
            "";


    try {

        req.admin = jwt.verify(token, JWT_SECRET);
        if (req.admin?.role !== "admin" || req.admin?.scope !== "proxy-generator-admin-v1") {
            throw new Error("invalid_scope");
        }

        next();

    }
    catch {

        return res
            .status(401)
            .json({

                error:
                    "unauthorized"

            });

    }

}


/* =========================================================
   EXPIRAR KEYS VENCIDAS
========================================================= */

function expireOldKeys() {

    db.prepare(`
        UPDATE keys

        SET status = 'expired'

        WHERE
            status = 'active'

            AND expires_at IS NOT NULL

            AND expires_at <= ?
    `)
    .run(
        Date.now()
    );

}


/* =========================================================
   KEY FORMAT
========================================================= */

function generateKeyString() {

    const alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    const bytes =
        crypto.randomBytes(6);

    let suffix =
        "";


    for(
        let i = 0;
        i < 6;
        i++
    ) {

        suffix +=
            alphabet[
                bytes[i] %
                alphabet.length
            ];

    }


    return (
        "PROXY-IOS-" +
        suffix
    );

}


/* =========================================================
   GERAR KEY ÚNICA
========================================================= */

function createUniqueKey(plan, durationMs, note, accessPlan = "basic") {
    const statement = db.prepare(`
        INSERT OR IGNORE INTO keys (
            license_key, plan, access_plan, duration_ms, status, created_at, note
        ) VALUES (?, ?, ?, ?, 'unused', ?, ?)
    `);

    for (let attempt = 0; attempt < 100; attempt++) {
        const licenseKey = generateKeyString();
        const result = statement.run(
            licenseKey, plan, accessPlan, durationMs, Date.now(), note
        );
        if (Number(result.changes) === 1) return licenseKey;
    }
    throw new Error("Falha ao gerar uma key única.");
}


/* =========================================================
   RESETAR CÓDIGO DA KEY
   Mantém expiração, status, IPv4 e demais campos.
========================================================= */

function resetLicenseKey(
    oldKey
) {

    for(
        let attempt = 0;
        attempt < 100;
        attempt++
    ) {

        const newKey =
            generateKeyString();


        try {

            const result =
                db.prepare(`
                    UPDATE keys

                    SET license_key = ?

                    WHERE license_key = ?
                `)
                .run(
                    newKey,
                    oldKey
                );


            if(
                Number(
                    result.changes
                ) === 1
            ) {

                return newKey;

            }


            return null;

        }
        catch(
            error
        ) {

            const message =
                String(
                    error.message || ""
                )
                .toLowerCase();


            if(
                message.includes(
                    "unique"
                )
                ||
                message.includes(
                    "constraint"
                )
            ) {

                continue;

            }


            throw error;

        }

    }


    throw new Error(
        "Falha ao gerar uma nova key única."
    );

}


/* =========================================================
   IPV4
========================================================= */

function validIpv4(
    value
) {

    const ip =
        String(
            value || ""
        )
        .trim();


    const parts =
        ip.split(".");


    if(
        parts.length !==
        4
    ) {

        return false;

    }


    return parts.every(
        part => {

            if(
                !/^\d{1,3}$/
                    .test(
                        part
                    )
            ) {

                return false;

            }


            const number =
                Number(
                    part
                );


            return (
                Number.isInteger(
                    number
                )
                &&
                number >= 0
                &&
                number <= 255
            );

        }
    );

}


/* =========================================================
   BUSCAR KEY
========================================================= */

function getKey(
    key
) {

    expireOldKeys();


    return db
        .prepare(`
            SELECT *

            FROM keys

            WHERE license_key = ?
        `)
        .get(
            key
        );

}


/* =========================================================
   LOGIN ADMIN
========================================================= */

app.post(
    "/api/admin/login",
    loginLimiter,
    (
        req,
        res
    ) => {

        const username =
            String(
                req.body?.username ||
                ""
            );

        const password =
            String(
                req.body?.password ||
                ""
            );


        if(
            username !==
            ADMIN_USERNAME
            ||
            password !==
            ADMIN_PASSWORD
        ) {

            return res
                .status(401)
                .json({

                    error:
                        "invalid_credentials"

                });

        }


        const token =
            jwt.sign(

                {

                    sub:
                        ADMIN_USERNAME,

                    role: "admin",
                    scope: "proxy-generator-admin-v1"

                },

                JWT_SECRET,

                {

                    expiresIn:
                        "12h"

                }

            );


        return res.json({

            ok:
                true,

            token,

            username:
                ADMIN_USERNAME

        });

    }
);


/* =========================================================
   ADMIN SESSION
========================================================= */

app.get(
    "/api/admin/me",
    adminAuth,
    (
        req,
        res
    ) => {

        return res.json({

            ok:
                true,

            username:
                req.admin.sub

        });

    }
);


/* =========================================================
   GERAR KEYS
========================================================= */

app.post(
    "/api/keys/generate",
    adminAuth,
    (
        req,
        res
    ) => {

        try {

            let {

                plan,

                customDays,

                quantity = 1,

                note = ""

            } =
                req.body ||
                {};


            plan = String(plan);
            const accessPlan = String(req.body?.accessPlan || req.body?.access_plan || "basic").trim().toLowerCase();
            if (!["basic", "advanced"].includes(accessPlan)) {
                return res.status(400).json({ error: "invalid_access_plan" });
            }


            quantity =
                Number(quantity);


            if(
                !Number.isFinite(
                    quantity
                )
            ) {

                quantity = 1;

            }


            quantity =
                Math.floor(
                    quantity
                );


            quantity =
                Math.max(
                    1,
                    Math.min(
                        100,
                        quantity
                    )
                );


            let durationMs;


            if(
                plan ===
                "custom"
            ) {

                const days =
                    Number(
                        customDays
                    );


                if(
                    !Number.isFinite(
                        days
                    )
                    ||
                    days <= 0
                    ||
                    days > 100000
                ) {

                    return res
                        .status(400)
                        .json({

                            error:
                                "invalid_custom_days"

                        });

                }


                durationMs =
                    Math.round(
                        days *
                        86400000
                    );

            }


            else if(

                Object.prototype
                    .hasOwnProperty
                    .call(
                        PLAN_MS,
                        plan
                    )

            ) {

                durationMs =
                    PLAN_MS[
                        plan
                    ];

            }


            else {

                return res
                    .status(400)
                    .json({

                        error:
                            "invalid_plan"

                    });

            }


            note =
                String(note)
                    .slice(
                        0,
                        200
                    );


            const generatedKeys =
                [];


            db.exec(
                "BEGIN IMMEDIATE;"
            );


            try {

                for(
                    let i = 0;
                    i < quantity;
                    i++
                ) {

                    generatedKeys.push(

                        createUniqueKey(

                            plan,

                            durationMs,

                            note,
                            accessPlan

                        )

                    );

                }


                db.exec(
                    "COMMIT;"
                );

            }
            catch(
                error
            ) {

                try {

                    db.exec(
                        "ROLLBACK;"
                    );

                }
                catch {}


                throw error;

            }


            return res
                .status(201)
                .json({

                    ok:
                        true,

                    keys:
                        generatedKeys

                });

        }
        catch(
            error
        ) {

            console.error(
                "[GENERATE ERROR]",
                error
            );


            return res
                .status(500)
                .json({

                    error:
                        "generate_failed",

                    message:
                        error.message

                });

        }

    }
);


app.get("/api/stats", adminAuth, (req, res) => {
    expireOldKeys();
    const row = db.prepare(`
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active,
            SUM(CASE WHEN status = 'unused' THEN 1 ELSE 0 END) AS unused,
            SUM(CASE WHEN status = 'paused' THEN 1 ELSE 0 END) AS paused,
            SUM(CASE WHEN status = 'expired' THEN 1 ELSE 0 END) AS expired,
            SUM(CASE WHEN access_plan = 'advanced' THEN 1 ELSE 0 END) AS advanced
        FROM keys
    `).get();
    return res.json({ ok: true, stats: Object.fromEntries(
        Object.entries(row).map(([key, value]) => [key, Number(value || 0)])
    ) });
});


/* =========================================================
   LISTAR / BUSCAR KEYS
========================================================= */

app.get(
    "/api/keys",
    adminAuth,
    (
        req,
        res
    ) => {

        try {

            expireOldKeys();


            const search =
                String(
                    req.query.q ||
                    ""
                )
                .trim();


            const status =
                String(
                    req.query.status ||
                    ""
                )
                .trim();


            let sql =
                `
                SELECT *

                FROM keys

                WHERE 1 = 1
                `;


            const params =
                [];


            if(
                search
            ) {

                sql +=
                    `
                    AND license_key LIKE ?
                    `;


                params.push(
                    "%" +
                    search +
                    "%"
                );

            }


            if(
                status
            ) {

                sql +=
                    `
                    AND status = ?
                    `;


                params.push(
                    status
                );

            }


            sql +=
                `
                ORDER BY id DESC

                LIMIT 500
                `;


            const rows =
                db
                    .prepare(sql)
                    .all(
                        ...params
                    );


            return res.json({

                ok:
                    true,

                keys:
                    rows

            });

        }
        catch(
            error
        ) {

            console.error(
                "[LIST ERROR]",
                error
            );


            return res
                .status(500)
                .json({

                    error:
                        "list_failed"

                });

        }

    }
);


/* =========================================================
   CONSULTAR UMA KEY
========================================================= */

app.get(
    "/api/keys/:key",
    adminAuth,
    (
        req,
        res
    ) => {

        const row =
            getKey(
                req.params.key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        return res.json({

            ok:
                true,

            key:
                row

        });

    }
);


/* =========================================================
   PAUSAR / RETOMAR TODAS
   Cada UPDATE e atomico. KEYS ja pausadas nao tem remaining_ms
   sobrescrito; unused, disabled e expired permanecem intactas.
========================================================= */

app.post("/api/keys/pause-all", adminAuth, (req, res) => {
    try {
        expireOldKeys();
        const now = Date.now();
        const result = db.prepare(`
            UPDATE keys
            SET
                status = 'paused',
                paused_at = ?,
                remaining_ms = CASE
                    WHEN expires_at IS NULL THEN NULL
                    ELSE MAX(0, expires_at - ?)
                END,
                expires_at = NULL
            WHERE status = 'active'
              AND (expires_at IS NULL OR expires_at > ?)
        `).run(now, now, now);

        return res.json({
            ok: true,
            action: "pause_all",
            affected: Number(result.changes || 0),
            paused_at: now
        });
    } catch (error) {
        console.error("[PAUSE ALL ERROR]", error);
        return res.status(500).json({ error: "pause_all_failed" });
    }
});

app.post("/api/keys/resume-all", adminAuth, (req, res) => {
    try {
        const now = Date.now();
        const result = db.prepare(`
            UPDATE keys
            SET
                status = 'active',
                paused_at = NULL,
                expires_at = CASE
                    WHEN remaining_ms IS NULL THEN NULL
                    ELSE ? + MAX(0, remaining_ms)
                END,
                remaining_ms = NULL
            WHERE status = 'paused'
        `).run(now);
        expireOldKeys();

        return res.json({
            ok: true,
            action: "resume_all",
            affected: Number(result.changes || 0),
            resumed_at: now
        });
    } catch (error) {
        console.error("[RESUME ALL ERROR]", error);
        return res.status(500).json({ error: "resume_all_failed" });
    }
});


/* =========================================================
   ADICIONAR HORAS EM TODAS
   Expiradas voltam a ficar ativas; lifetime nao e alterada.
========================================================= */

app.post("/api/keys/add-hours-all", adminAuth, (req, res) => {
    const hours = Number(req.body?.hours);

    if (!Number.isFinite(hours) || hours <= 0 || hours > 100000) {
        return res.status(400).json({ error: "invalid_hours" });
    }

    const addMs = Math.round(hours * 60 * 60 * 1000);
    let transactionStarted = false;

    try {
        expireOldKeys();
        db.exec("BEGIN IMMEDIATE");
        transactionStarted = true;

        const now = Date.now();
        const rows = db.prepare("SELECT * FROM keys").all();

        const addUnused = db.prepare(`
            UPDATE keys
            SET duration_ms = COALESCE(duration_ms, 0) + ?
            WHERE id = ?
        `);
        const addPaused = db.prepare(`
            UPDATE keys
            SET remaining_ms = COALESCE(remaining_ms, 0) + ?
            WHERE id = ?
        `);
        const reactivateExpired = db.prepare(`
            UPDATE keys
            SET
                status = 'active',
                expires_at = ?,
                paused_at = NULL,
                remaining_ms = NULL
            WHERE id = ?
        `);
        const setExpiration = db.prepare(`
            UPDATE keys
            SET expires_at = ?
            WHERE id = ?
        `);
        const extendExpiration = db.prepare(`
            UPDATE keys
            SET expires_at = expires_at + ?
            WHERE id = ?
        `);

        let affected = 0;
        let skippedLifetime = 0;

        for (const row of rows) {
            if (
                row.duration_ms === null &&
                row.expires_at === null &&
                row.remaining_ms === null
            ) {
                skippedLifetime++;
                continue;
            }

            let result;

            if (row.status === "unused") {
                result = addUnused.run(addMs, row.id);
            } else if (row.status === "paused") {
                result = addPaused.run(addMs, row.id);
            } else if (row.status === "expired") {
                result = reactivateExpired.run(now + addMs, row.id);
            } else if (row.status === "disabled") {
                if (row.activated_at) {
                    if (!row.expires_at) {
                        skippedLifetime++;
                        continue;
                    }
                    const base = Math.max(now, Number(row.expires_at));
                    result = setExpiration.run(base + addMs, row.id);
                } else {
                    result = addUnused.run(addMs, row.id);
                }
            } else {
                if (row.expires_at === null) {
                    skippedLifetime++;
                    continue;
                }
                result = extendExpiration.run(addMs, row.id);
            }

            affected += Number(result.changes || 0);
        }

        db.exec("COMMIT");
        transactionStarted = false;

        return res.json({
            ok: true,
            action: "add_hours_all",
            affected,
            hours,
            skipped_lifetime: skippedLifetime
        });
    } catch (error) {
        if (transactionStarted) {
            try {
                db.exec("ROLLBACK");
            } catch (rollbackError) {
                console.error("[ADD HOURS ALL ROLLBACK ERROR]", rollbackError);
            }
        }
        console.error("[ADD HOURS ALL ERROR]", error);
        return res.status(500).json({ error: "add_hours_all_failed" });
    }
});


/* =========================================================
   RESETAR IPV4 DE TODAS
   Nao altera dispositivo, status ou validade das keys.
========================================================= */

app.post("/api/keys/reset-ipv4-all", adminAuth, (req, res) => {
    try {
        const result = db.prepare(`
            UPDATE keys
            SET
                bound_ipv4 = NULL,
                ip_changes_used = COALESCE(ip_changes_used, 0) + 1
            WHERE bound_ipv4 IS NOT NULL
        `).run();

        return res.json({
            ok: true,
            action: "reset_ipv4_all",
            affected: Number(result.changes || 0)
        });
    } catch (error) {
        console.error("[RESET IPV4 ALL ERROR]", error);
        return res.status(500).json({ error: "reset_ipv4_all_failed" });
    }
});


/* =========================================================
   PAUSAR
========================================================= */

app.post(
    "/api/keys/:key/pause",
    adminAuth,
    (
        req,
        res
    ) => {

        const row =
            getKey(
                req.params.key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        if(
            row.status !==
            "active"
        ) {

            return res
                .status(409)
                .json({

                    error:
                        "not_active"

                });

        }


        const now =
            Date.now();


        const remaining =
            row.expires_at
                ?
                Math.max(
                    0,
                    Number(
                        row.expires_at
                    ) -
                    now
                )
                :
                null;


        db.prepare(`
            UPDATE keys

            SET
                status = 'paused',
                paused_at = ?,
                remaining_ms = ?,
                expires_at = NULL

            WHERE id = ?
        `)
        .run(
            now,
            remaining,
            row.id
        );


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   RETOMAR
========================================================= */

app.post(
    "/api/keys/:key/resume",
    adminAuth,
    (
        req,
        res
    ) => {

        const row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE license_key = ?
            `)
            .get(
                req.params.key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        if(
            row.status !==
            "paused"
        ) {

            return res
                .status(409)
                .json({

                    error:
                        "not_paused"

                });

        }


        const now =
            Date.now();


        const expiresAt =
            row.remaining_ms ===
            null
            ||
            row.remaining_ms ===
            undefined

                ?

                null

                :

                now +
                Number(
                    row.remaining_ms
                );


        db.prepare(`
            UPDATE keys

            SET
                status = 'active',
                paused_at = NULL,
                remaining_ms = NULL,
                expires_at = ?

            WHERE id = ?
        `)
        .run(
            expiresAt,
            row.id
        );


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   RESET IPV4
========================================================= */

app.post(
    "/api/keys/:key/reset-ipv4",
    adminAuth,
    (
        req,
        res
    ) => {

        const current = getKey(req.params.key);
        if (!current) return res.status(404).json({error:"not_found"});
        if (current.bound_ipv4 && Number(current.ip_changes_used||0)>=IP_CHANGE_LIMIT)
            return res.status(409).json({error:"ip_change_limit_reached",...ipUsage(current)});
        const result = db.prepare(`
            UPDATE keys SET bound_ipv4 = NULL,
                ip_changes_used = ip_changes_used + CASE WHEN bound_ipv4 IS NOT NULL THEN 1 ELSE 0 END
            WHERE license_key = ?
        `).run(req.params.key);


        if(
            Number(
                result.changes
            ) === 0
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   RESET DEVICE (ALIAS LEGADO)
========================================================= */

app.post(
    "/api/keys/:key/reset-device",
    adminAuth,
    (
        req,
        res
    ) => {

        const current = getKey(req.params.key);
        if (!current) return res.status(404).json({error:"not_found"});
        if (current.bound_ipv4 && Number(current.ip_changes_used||0)>=IP_CHANGE_LIMIT)
            return res.status(409).json({error:"ip_change_limit_reached",...ipUsage(current)});
        const result = db.prepare(`
            UPDATE keys SET device_token = NULL, bound_ipv4 = NULL,
                ip_changes_used = ip_changes_used + CASE WHEN bound_ipv4 IS NOT NULL THEN 1 ELSE 0 END
            WHERE license_key = ?
        `).run(req.params.key);


        if(
            Number(
                result.changes
            ) === 0
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   RESET KEY
   Não reseta tempo nem expiração.
========================================================= */

app.post(
    "/api/keys/:key/reset-key",
    adminAuth,
    (
        req,
        res
    ) => {

        try {

            const oldKey =
                String(
                    req.params.key ||
                    ""
                );


            const row =
                db.prepare(`
                    SELECT *

                    FROM keys

                    WHERE license_key = ?
                `)
                .get(
                    oldKey
                );


            if(
                !row
            ) {

                return res
                    .status(404)
                    .json({

                        error:
                            "not_found"

                    });

            }


            const newKey =
                resetLicenseKey(
                    oldKey
                );


            if(
                !newKey
            ) {

                return res
                    .status(404)
                    .json({

                        error:
                            "not_found"

                    });

            }


            return res.json({

                ok:
                    true,

                old_key:
                    oldKey,

                new_key:
                    newKey,

                status:
                    row.status,

                expires_at:
                    row.expires_at,

                remaining_ms:
                    row.remaining_ms,

                bound_ipv4:
                    row.bound_ipv4

            });

        }
        catch(
            error
        ) {

            console.error(
                "[RESET KEY ERROR]",
                error
            );


            return res
                .status(500)
                .json({

                    error:
                        "reset_key_failed",

                    message:
                        error.message

                });

        }

    }
);


/* =========================================================
   ADICIONAR HORAS
========================================================= */

app.post(
    "/api/keys/:key/add-hours",
    adminAuth,
    (
        req,
        res
    ) => {

        const hours =
            Number(
                req.body?.hours
            );


        if(
            !Number.isFinite(
                hours
            )
            ||
            hours <= 0
            ||
            hours > 100000
        ) {

            return res
                .status(400)
                .json({

                    error:
                        "invalid_hours"

                });

        }


        let row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE license_key = ?
            `)
            .get(
                req.params.key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        const addMs =
            Math.round(
                hours *
                60 *
                60 *
                1000
            );


        if(
            row.duration_ms ===
            null
            &&
            row.expires_at ===
            null
            &&
            row.remaining_ms ===
            null
        ) {

            return res
                .status(409)
                .json({

                    error:
                        "lifetime_key"

                });

        }


        if(
            row.status ===
            "unused"
        ) {

            db.prepare(`
                UPDATE keys

                SET duration_ms =
                    COALESCE(
                        duration_ms,
                        0
                    ) + ?

                WHERE id = ?
            `)
            .run(
                addMs,
                row.id
            );

        }


        else if(
            row.status ===
            "paused"
        ) {

            db.prepare(`
                UPDATE keys

                SET remaining_ms =
                    COALESCE(
                        remaining_ms,
                        0
                    ) + ?

                WHERE id = ?
            `)
            .run(
                addMs,
                row.id
            );

        }


        else if(
            row.status ===
            "expired"
        ) {

            db.prepare(`
                UPDATE keys

                SET
                    status = 'active',
                    expires_at = ?,
                    paused_at = NULL,
                    remaining_ms = NULL

                WHERE id = ?
            `)
            .run(
                Date.now() +
                addMs,
                row.id
            );

        }


        else if(
            row.status ===
            "disabled"
        ) {

            if(
                row.activated_at
            ) {

                const base =
                    row.expires_at
                        ?
                        Math.max(
                            Date.now(),
                            Number(
                                row.expires_at
                            )
                        )
                        :
                        null;


                if(
                    base ===
                    null
                ) {

                    return res
                        .status(409)
                        .json({

                            error:
                                "lifetime_key"

                        });

                }


                db.prepare(`
                    UPDATE keys

                    SET expires_at = ?

                    WHERE id = ?
                `)
                .run(
                    base +
                    addMs,
                    row.id
                );

            }
            else {

                db.prepare(`
                    UPDATE keys

                    SET duration_ms =
                        COALESCE(
                            duration_ms,
                            0
                        ) + ?

                    WHERE id = ?
                `)
                .run(
                    addMs,
                    row.id
                );

            }

        }


        else {

            if(
                row.expires_at ===
                null
            ) {

                return res
                    .status(409)
                    .json({

                        error:
                            "lifetime_key"

                    });

            }


            db.prepare(`
                UPDATE keys

                SET expires_at =
                    expires_at + ?

                WHERE id = ?
            `)
            .run(
                addMs,
                row.id
            );

        }


        row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE id = ?
            `)
            .get(
                row.id
            );


        return res.json({

            ok:
                true,

            key:
                row

        });

    }
);


app.post("/api/keys/:key/plan", adminAuth, (req, res) => {
    const accessPlan = String(req.body?.accessPlan || req.body?.access_plan || "").trim().toLowerCase();
    if (!["basic", "advanced"].includes(accessPlan)) {
        return res.status(400).json({ error: "invalid_access_plan" });
    }
    const key = String(req.params.key || "").trim().toUpperCase();
    const result = db.prepare(
        "UPDATE keys SET access_plan = ? WHERE license_key = ?"
    ).run(accessPlan, key);
    if (!result.changes) return res.status(404).json({ error: "not_found" });
    return res.json({ ok: true, key: getKey(key) });
});


/* =========================================================
   DESATIVAR
========================================================= */

app.post(
    "/api/keys/:key/disable",
    adminAuth,
    (
        req,
        res
    ) => {

        const result =
            db.prepare(`
                UPDATE keys

                SET status = 'disabled'

                WHERE license_key = ?
            `)
            .run(
                req.params.key
            );


        if(
            Number(
                result.changes
            ) === 0
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   REATIVAR
========================================================= */

app.post(
    "/api/keys/:key/enable",
    adminAuth,
    (
        req,
        res
    ) => {

        const row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE license_key = ?
            `)
            .get(
                req.params.key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        let status =
            row.activated_at
                ?
                "active"
                :
                "unused";


        if(
            row.expires_at
            &&
            Number(
                row.expires_at
            ) <=
            Date.now()
        ) {

            status =
                "expired";

        }


        db.prepare(`
            UPDATE keys

            SET status = ?

            WHERE id = ?
        `)
        .run(
            status,
            row.id
        );


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   EXCLUIR
========================================================= */

app.delete(
    "/api/keys/:key",
    adminAuth,
    (
        req,
        res
    ) => {

        const result =
            db.prepare(`
                DELETE FROM keys

                WHERE license_key = ?
            `)
            .run(
                req.params.key
            );


        if(
            Number(
                result.changes
            ) === 0
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "not_found"

                });

        }


        return res.json({

            ok:
                true

        });

    }
);


/* =========================================================
   SINCRONIZAR IPV4 - SOMENTE O BACKEND REMOTE AUTENTICADO
   A key nunca e reativada nem tem sua validade alterada.
========================================================= */
app.get("/api/client/ip-changes", syncServiceAuth, (req,res) => {
    const key = String(req.query.key || "").trim().toUpperCase();
    if (!/^PROXY-IOS-[A-Z0-9]{6}$/.test(key)) return res.status(400).json({error:"invalid_key_format"});
    const row = getKey(key);
    if (!row) return res.status(404).json({error:"invalid_key"});
    res.set("Cache-Control","no-store");
    return res.json({ok:true, bound_ipv4:row.bound_ipv4, status:row.status, plan:row.access_plan, duration:row.plan, ...ipUsage(row)});
});

const syncIpv4InsideTransaction = (key, newIp) => {
    // Transacao IMMEDIATE do SQLite impede duas trocas simultaneas no mesmo registro.
    const row = db.prepare("SELECT * FROM keys WHERE license_key = ?").get(key);
    if (!row) return {http:404,error:"invalid_key"};
    if (row.status !== "active") return {http:403,error:row.status};
    if (row.expires_at !== null && Number(row.expires_at) <= Date.now()) {
        db.prepare("UPDATE keys SET status = 'expired' WHERE id = ?").run(row.id);
        return {http:403,error:"expired"};
    }
    const oldIp = row.bound_ipv4 || null;
    const changed = Boolean(oldIp && oldIp !== newIp);
    if (changed && Number(row.ip_changes_used || 0) >= IP_CHANGE_LIMIT) {
        return {http:409,error:"ip_change_limit_reached",...ipUsage(row)};
    }
    if (oldIp !== newIp) {
        db.prepare(`UPDATE keys SET bound_ipv4 = ?,
          ip_changes_used = ip_changes_used + ?, last_seen_at = ? WHERE id = ?`)
          .run(newIp, changed ? 1 : 0, Date.now(), row.id);
    }
    const updated = db.prepare("SELECT * FROM keys WHERE id = ?").get(row.id);
    return {http:200,ok:true, changed, previous_ipv4:oldIp,
        bound_ipv4:updated.bound_ipv4, status:updated.status, plan:updated.access_plan,
        duration:updated.plan,
        activated_at:updated.activated_at, expires_at:updated.expires_at,
        paused_at:updated.paused_at, remaining_ms:updated.remaining_ms,
        ...ipUsage(updated)};
};

// Compatível com a interface atual do gerador: db.prepare() e db.exec().
// BEGIN IMMEDIATE serializa leituras/escritas, evitando ultrapassar 10 trocas.
function atomicSyncIpv4(key, newIp) {
    db.exec("BEGIN IMMEDIATE;");
    try {
        const result = syncIpv4InsideTransaction(key, newIp);
        db.exec("COMMIT;");
        return result;
    } catch (error) {
        try { db.exec("ROLLBACK;"); } catch (_) { /* preservar erro original */ }
        throw error;
    }
}

app.post("/api/client/sync-ipv4",syncServiceAuth,(req,res)=>{
    const key=String(req.body?.key||"").trim().toUpperCase();
    const ipv4=String(req.body?.ipv4||"").trim();
    if (!/^PROXY-IOS-[A-Z0-9]{6}$/.test(key)) return res.status(400).json({error:"invalid_key_format"});
    if (!validIpv4(ipv4)) return res.status(400).json({error:"invalid_ipv4"});
    try {
        const outcome = atomicSyncIpv4(key,ipv4);
        res.set("Cache-Control","no-store");
        return res.status(outcome.http).json(outcome);
    } catch(err) {
        console.error("[IP SYNC]",err.message);
        return res.status(500).json({error:"sync_failed"});
    }
});

/* =========================================================
   CLIENT ACTIVATE
   KEY + IPV4
========================================================= */

app.post(
    "/api/client/activate",
    (
        req,
        res
    ) => {

        expireOldKeys();


        const key =
            String(
                req.body?.key ||
                ""
            )
            .trim()
            .toUpperCase();


        const ipv4 =
            String(
                req.body?.ipv4 ||
                ""
            )
            .trim();


        if(
            !key
            ||
            !ipv4
        ) {

            return res
                .status(400)
                .json({

                    error:
                        "missing_fields"

                });

        }


        if(
            !/^PROXY-IOS-[A-Z0-9]{6}$/
                .test(
                    key
                )
        ) {

            return res
                .status(400)
                .json({

                    error:
                        "invalid_key_format"

                });

        }


        if(
            !validIpv4(
                ipv4
            )
        ) {

            return res
                .status(400)
                .json({

                    error:
                        "invalid_ipv4"

                });

        }


        let row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE license_key = ?
            `)
            .get(
                key
            );


        if(
            !row
        ) {

            return res
                .status(404)
                .json({

                    error:
                        "invalid_key"

                });

        }


        if(
            row.status ===
            "disabled"
            ||
            row.status ===
            "expired"
            ||
            row.status ===
            "paused"
        ) {

            return res
                .status(403)
                .json({

                    error:
                        row.status

                });

        }


        if(
            row.bound_ipv4
            &&
            row.bound_ipv4 !==
            ipv4
        ) {

            return res
                .status(403)
                .json({

                    error:
                        "ipv4_mismatch"

                });

        }


        const now =
            Date.now();


        if(
            row.status ===
            "unused"
        ) {

            const expiresAt =
                row.duration_ms ===
                null
                ||
                row.duration_ms ===
                undefined

                    ?

                    null

                    :

                    now +
                    Number(
                        row.duration_ms
                    );


            db.prepare(`
                UPDATE keys

                SET
                    status = 'active',
                    bound_ipv4 = ?,
                    activated_at = ?,
                    expires_at = ?,
                    last_seen_at = ?

                WHERE id = ?
            `)
            .run(

                ipv4,

                now,

                expiresAt,

                now,

                row.id

            );

        }


        else {

            db.prepare(`
                UPDATE keys

                SET
                    bound_ipv4 =
                        COALESCE(
                            bound_ipv4,
                            ?
                        ),

                    last_seen_at = ?

                WHERE id = ?
            `)
            .run(

                ipv4,

                now,

                row.id

            );

        }


        row =
            db.prepare(`
                SELECT *

                FROM keys

                WHERE id = ?
            `)
            .get(
                row.id
            );


        return res.json({

            ok:
                true,

            status:
                row.status,

            plan:
                row.access_plan,

            duration:
                row.plan,

            bound_ipv4:
                row.bound_ipv4,

            activated_at:
                row.activated_at,

            expires_at:
                row.expires_at,

            paused_at:
                row.paused_at,

            remaining_ms:
                row.remaining_ms

        });

    }
);


/* =========================================================
   HEALTH
========================================================= */

app.get(
    "/api/health",
    (
        req,
        res
    ) => {

        return res.json({

            ok:
                true,

            service:
                "proxygenerator",

            auth_mode: "key_ipv4",
            build: "2026-12-18-proxy-generator-v1",
            key_prefix: "PROXY-IOS-",
            plans: ["basic", "advanced"],
            sync_configured: syncSecretReady,

            timestamp:
                Date.now()

        });

    }
);


/* =========================================================
   SITE
========================================================= */

app.use(
    express.static(
        path.join(
            __dirname,
            "public"
        )
    )
);


app.get(
    "*",
    (
        req,
        res
    ) => {

        res.sendFile(

            path.join(
                __dirname,
                "public",
                "index.html"
            )

        );

    }
);


/* =========================================================
   ERROR HANDLER
========================================================= */

app.use(
    (
        error,
        req,
        res,
        next
    ) => {

        console.error(
            "[SERVER ERROR]",
            error
        );


        return res
            .status(500)
            .json({

                error:
                    "internal_error"

            });

    }
);


/* =========================================================
   START
========================================================= */

app.listen(
    PORT,
    "0.0.0.0",
    () => {

        console.log(
            `PROXY GENERATOR on ${PORT} | auth=KEY+IPv4`
        );

    }
);

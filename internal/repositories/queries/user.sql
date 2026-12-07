-- name: CreateUser :one
INSERT INTO users (user_name, email, password_hash, avatar_url)
VALUES ($1, $2, $3, $4)
RETURNING id, user_name, role, email, avatar_url, created_at;
-- name: GetUserByEmail :one
SELECT * FROM users
WHERE email = $1 LIMIT 1;

-- name: GetUserByID :one
SELECT * FROM users
WHERE ID = $1 LIMIT 1;
-- name: GetUserNameByID :one
SELECT user_name FROM users
WHERE ID = $1 LIMIT 1;

-- name: GetUserWithStatsByUserID :one
SELECT
    u.user_name,
    u.role,
    u.email,
    u.avatar_url,
    COUNT(st.id) AS test_completed,
    COALESCE(MAX(st.wpm), 0)::FLOAT AS best_wpm,
    COALESCE(AVG(st.accuracy), 0)::FLOAT AS average_accuracy
FROM users u
LEFT JOIN test_results st ON u.id = st.user_id
WHERE u.id = $1
GROUP BY u.id, u.user_name, u.role, u.email, u.avatar_url;


-- name: IncrementTokenVersion :one
UPDATE users
SET token_version = token_version + 1
WHERE id = $1
RETURNING token_version;
-- -- name: GetOTPHashByUserID :one
-- SELECT
--     ev.id,
--     ev.user_id,
--     ev.otp_hash,
--     ev.expires_at,
--     ev.attempts,
--     u.email
-- FROM email_verifications ev
-- INNER JOIN users u ON ev.user_id = u.id
-- WHERE ev.user_id = $1
-- ORDER BY ev.created_at DESC
-- LIMIT 1;

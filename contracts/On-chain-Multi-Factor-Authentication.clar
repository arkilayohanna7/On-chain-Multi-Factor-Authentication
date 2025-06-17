;; On-chain Multi-Factor Authentication Smart Contract
;; Version: 1.0.0

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_ALREADY_REGISTERED (err u101))
(define-constant ERR_NOT_REGISTERED (err u102))
(define-constant ERR_INVALID_CODE (err u103))
(define-constant ERR_CODE_EXPIRED (err u104))
(define-constant ERR_ATTEMPTS_EXCEEDED (err u105))

;; Data Variables
(define-data-var max-attempts uint u3)
(define-data-var code-validity-blocks uint u144) ;; ~24 hours in blocks

;; Data Maps
(define-map user-profiles
    principal
    {
        registered: bool,
        recovery-address: (optional principal),
        last-auth-height: uint,
        auth-attempts: uint,
        backup-codes: (list 5 uint),
        device-signatures: (list 3 (buff 65)),
    }
)

(define-map auth-sessions
    principal
    {
        code: uint,
        expiry: uint,
        verified: bool,
    }
)

;; Private Functions
(define-private (validate-auth-code
        (user principal)
        (submitted-code uint)
    )
    (let (
            (session (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED))
            (current-height burn-block-height)
        )
        (asserts! (<= current-height (get expiry session)) ERR_CODE_EXPIRED)
        (asserts! (is-eq (get code session) submitted-code) ERR_INVALID_CODE)
        (ok true)
    )
)

(define-private (increment-auth-attempts (user principal))
    (let (
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
            (current-attempts (+ (get auth-attempts profile) u1))
        )
        (asserts! (< current-attempts (var-get max-attempts))
            ERR_ATTEMPTS_EXCEEDED
        )
        (map-set user-profiles user
            (merge profile { auth-attempts: current-attempts })
        )
        (ok true)
    )
)

(define-private (reset-auth-attempts (user principal))
    (let ((profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED)))
        (map-set user-profiles user (merge profile { auth-attempts: u0 }))
        (ok true)
    )
)

;; Public Functions
(define-public (register-user (recovery-address (optional principal)))
    (let ((user tx-sender))
        (asserts! (is-none (map-get? user-profiles user)) ERR_ALREADY_REGISTERED)
        (map-set user-profiles user {
            registered: true,
            recovery-address: recovery-address,
            last-auth-height: u0,
            auth-attempts: u0,
            backup-codes: (list u0 u0 u0 u0 u0),
            device-signatures: (list 0x000000 0x000000 0x000000),
        })
        (ok true)
    )
)

(define-public (initiate-auth)
    (let (
            (user tx-sender)
            (auth-code burn-block-height) ;; Using block height as seed (simplified)
            (expiry-height (+ burn-block-height (var-get code-validity-blocks)))
        )
        (asserts! (is-some (map-get? user-profiles user)) ERR_NOT_REGISTERED)
        (map-set auth-sessions user {
            code: auth-code,
            expiry: expiry-height,
            verified: false,
        })
        (ok auth-code)
    )
)

(define-public (verify-auth-code (submitted-code uint))
    (let ((user tx-sender))
        (try! (increment-auth-attempts user))
        (try! (validate-auth-code user submitted-code))
        (map-set auth-sessions user
            (merge (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED) { verified: true })
        )
        (try! (reset-auth-attempts user))
        (ok true)
    )
)

(define-public (add-backup-code (code uint))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { backup-codes: (unwrap-panic (as-max-len? (append (get backup-codes profile) code) u5)) })
        )
        (ok true)
    )
)

(define-public (add-device-signature (signature (buff 65)))
    (let (
            (user tx-sender)
            (profile (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
        )
        (map-set user-profiles user
            (merge profile { device-signatures: (unwrap-panic (as-max-len? (append (get device-signatures profile) signature) u3)) })
        )
        (ok true)
    )
)

;; Read-only Functions
(define-read-only (get-user-profile (user principal))
    (ok (unwrap! (map-get? user-profiles user) ERR_NOT_REGISTERED))
)

(define-read-only (is-auth-verified (user principal))
    (ok (get verified (unwrap! (map-get? auth-sessions user) ERR_NOT_REGISTERED)))
)

;; Admin Functions
(define-public (update-max-attempts (new-max uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (var-set max-attempts new-max)
        (ok true)
    )
)

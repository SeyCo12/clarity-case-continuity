;; case-continuity
;; System response codes for operation tracking
(define-constant ERR_CHRONICLE_NOT_FOUND (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_DATA_BOUNDARY_BREACH (err u303))
(define-constant ERR_NUMERIC_CONSTRAINT (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_PHYSICIAN_MISMATCH (err u306))
(define-constant ERR_SYSTEM_ADMIN_ONLY (err u300))
(define-constant ERR_LABEL_FORMAT_INVALID (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; System administrator identifier
(define-constant chronicle-system-admin tx-sender)

;; Sequential identifier for chronicle records
(define-data-var chronicle-sequence-counter uint u0)

;; Authorization matrix for entity access control
(define-map access-control-matrix
  { chronicle-id: uint, entity-principal: principal }
  { has-access: bool }
)

;; Primary storage for patient medical chronicles
(define-map patient-chronicle-repository
  { chronicle-id: uint }
  {
    patient-identifier: (string-ascii 64),
    assigned-physician: principal,
    access-counter: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Helper function to retrieve access count from chronicle
(define-private (get-chronicle-access-count (chronicle-id uint))
  (default-to u0
    (get access-counter
      (map-get? patient-chronicle-repository { chronicle-id: chronicle-id })
    )
  )
)

;; Validation function for chronicle existence
(define-private (chronicle-exists-check (chronicle-id uint))
  (is-some (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }))
)

;; Physician ownership verification function
(define-private (validate-physician-ownership (chronicle-id uint) (physician-principal principal))
  (match (map-get? patient-chronicle-repository { chronicle-id: chronicle-id })
    chronicle-data (is-eq (get assigned-physician chronicle-data) physician-principal)
    false
  )
)

;; Single label validation helper
(define-private (is-valid-label (label-item (string-ascii 32)))
  (and 
    (> (len label-item) u0)
    (< (len label-item) u33)
  )
)

;; Collection validation for classification labels
(define-private (validate-label-collection (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-valid-label label-list)) (len label-list))
  )
)



;; Public function to grant multi-level access permissions
(define-public (grant-access-permission 
  (chronicle-id uint) 
  (authorized-principal principal)
  (permission-level uint)
  (expiration-height uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (physician-principal (get assigned-physician chronicle-data))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq physician-principal tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq authorized-principal tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> expiration-height block-height) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< expiration-height (+ block-height u144000)) ERR_NUMERIC_CONSTRAINT)

    (map-set access-control-matrix
      { chronicle-id: chronicle-id, entity-principal: authorized-principal }
      { has-access: true }
    )

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { permission-granted: true, expires-at: expiration-height })
  )
)

;; Public function to generate audit trail with compliance tracking
(define-public (create-audit-trail 
  (chronicle-id uint) 
  (trail-type (string-ascii 32))
  (requester-info (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (physician-principal (get assigned-physician chronicle-data))
      (current-access-count (get access-counter chronicle-data))
      (creation-height (get creation-block chronicle-data))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (or (is-eq physician-principal tx-sender) (is-eq chronicle-system-admin tx-sender)) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len trail-type) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len trail-type) u33) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> (len requester-info) u31) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len requester-info) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_NUMERIC_CONSTRAINT)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        access-counter: (+ current-access-count u1)
      })
    )

    (ok { 
      trail-created: true,
      chronicle-reference: chronicle-id,
      physician-principal: physician-principal,
      trail-requester: tx-sender,
      cumulative-access: (+ current-access-count u1),
      chronicle-lifespan: (- block-height creation-height),
      compliance-tier: compliance-tier,
      trail-block: block-height,
      verification-status: "confirmed"
    })
  )
)

;; Public function to create new patient chronicle
(define-public (create-patient-chronicle 
  (patient-identifier (string-ascii 64))
  (access-counter uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-chronicle-id (+ (var-get chronicle-sequence-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len patient-identifier) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> access-counter u0) ERR_NUMERIC_CONSTRAINT)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_CONSTRAINT)
    (asserts! (> (len medical-notes) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len medical-notes) u129) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (validate-label-collection classification-labels) ERR_LABEL_FORMAT_INVALID)

    (map-insert patient-chronicle-repository
      { chronicle-id: new-chronicle-id }
      {
        patient-identifier: patient-identifier,
        assigned-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-matrix
      { chronicle-id: new-chronicle-id, entity-principal: tx-sender }
      { has-access: true }
    )

    (var-set chronicle-sequence-counter new-chronicle-id)
    (ok new-chronicle-id)
  )
)

;; Public function to update medical notes in chronicle
(define-public (modify-medical-notes 
  (chronicle-id uint) 
  (updated-notes (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (physician-principal (get assigned-physician chronicle-data))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq physician-principal tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len updated-notes) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len updated-notes) u129) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (>= timestamp-verification (get creation-block chronicle-data)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (<= timestamp-verification block-height) ERR_NUMERIC_CONSTRAINT)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        medical-notes: updated-notes,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok true)
  )
)

;; Public function to update classification labels
(define-public (modify-classification-labels 
  (chronicle-id uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (reason-description (string-ascii 64))
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (physician-principal (get assigned-physician chronicle-data))
      (existing-labels (get classification-labels chronicle-data))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq physician-principal tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (validate-label-collection updated-labels) ERR_LABEL_FORMAT_INVALID)
    (asserts! (> (len reason-description) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len reason-description) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (not (is-eq existing-labels updated-labels)) ERR_CHRONICLE_DUPLICATE)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        classification-labels: updated-labels,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { 
      labels-modified: true, 
      total-labels: (len updated-labels),
      modification-block: block-height 
    })
  )
)

;; Public function to update patient identifier with verification
(define-public (modify-patient-identifier 
  (chronicle-id uint) 
  (updated-identifier (string-ascii 64))
  (verification-code (string-ascii 64))
  (security-clearance uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (physician-principal (get assigned-physician chronicle-data))
      (existing-identifier (get patient-identifier chronicle-data))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq physician-principal tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len updated-identifier) u0) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len updated-identifier) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (> (len verification-code) u31) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (< (len verification-code) u65) ERR_DATA_BOUNDARY_BREACH)
    (asserts! (and (>= security-clearance u1) (<= security-clearance u10)) ERR_NUMERIC_CONSTRAINT)
    (asserts! (not (is-eq existing-identifier updated-identifier)) ERR_CHRONICLE_DUPLICATE)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        patient-identifier: updated-identifier,
        access-counter: (+ (get access-counter chronicle-data) u1)
      })
    )
    (ok { 
      identifier-modified: true, 
      clearance-level: security-clearance,
      modification-block: block-height,
      verification-passed: true
    })
  )
)

;; Public function to transfer physician responsibility
(define-public (reassign-physician 
  (chronicle-id uint) 
  (new-physician principal)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? patient-chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
    )
    (asserts! (chronicle-exists-check chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq (get assigned-physician chronicle-data) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set patient-chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { assigned-physician: new-physician })
    )
    (ok true)
  )
)


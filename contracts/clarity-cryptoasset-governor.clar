;; cryptoasset-governer

(define-constant CONTRACT_DEPLOYER tx-sender)
(define-constant ERR_ITEM_ABSENT (err u301))
(define-constant ERR_ITEM_PRESENT (err u302))
(define-constant ERR_NAME_INVALID (err u303))
(define-constant ERR_SIZE_INVALID (err u304))
(define-constant ERR_NOT_AUTHORIZED (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_NO_PERMISSION (err u308))
(define-constant ERR_AUTH_FAILED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_ALREADY_TRACKED (err u311))
(define-constant ERR_NOT_TRACKED (err u312))

(define-data-var registry-item-count uint u0)

(define-map collection-registry
  { item-id: uint }
  {
    item-name: (string-ascii 64),
    custodian-address: principal,
    mass-value: uint,
    registration-height: uint,
    origin-sector: (string-ascii 32),
    metadata-info: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-map tracking-preferences
  { tracker-address: principal, item-id: uint }
  {
    tracked-at-block: uint,
    last-updated-block: uint
  }
)

(define-map permission-ledger
  { item-id: uint, accessor-address: principal }
  { 
    access-granted: bool,
    granted-by: principal,
    grant-block-height: uint
  }
)

(define-private (does-item-exist (item-id uint))
  (is-some (map-get? collection-registry { item-id: item-id }))
)


(define-private (get-item-mass (item-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? collection-registry { item-id: item-id })
    )
  )
)

(define-private (is-tag-valid (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-tag-valid tag-list)) (len tag-list))
  )
)
(define-private (is-item-custodian (item-id uint) (caller-address principal))
  (match (map-get? collection-registry { item-id: item-id })
    item-data (is-eq (get custodian-address item-data) caller-address)
    false
  )
)

(define-private (is-principal-valid (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

(define-private (has-view-access (item-id uint) (viewer-address principal))
  (match (map-get? permission-ledger { item-id: item-id, accessor-address: viewer-address })
    access-data (get access-granted access-data)
    false
  )
)

(define-private (is-tracked-by-user (item-id uint) (tracker-address principal))
  (is-some (map-get? tracking-preferences { tracker-address: tracker-address, item-id: item-id }))
)


(define-public (register-new-item (name-text (string-ascii 64)) (mass uint) (sector (string-ascii 32)) 
                                   (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-item-id (+ (var-get registry-item-count) u1))
    )
    (asserts! (> (len name-text) u0) ERR_NAME_INVALID)
    (asserts! (< (len name-text) u65) ERR_NAME_INVALID)
    (asserts! (> mass u0) ERR_SIZE_INVALID)
    (asserts! (< mass u1000000000) ERR_SIZE_INVALID)
    (asserts! (> (len sector) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len sector) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len metadata) u0) ERR_NAME_INVALID)
    (asserts! (< (len metadata) u129) ERR_NAME_INVALID)
    (asserts! (are-tags-valid tags) ERR_NAME_INVALID)

    (map-insert collection-registry
      { item-id: new-item-id }
      {
        item-name: name-text,
        custodian-address: tx-sender,
        mass-value: mass,
        registration-height: block-height,
        origin-sector: sector,
        metadata-info: metadata,
        category-tags: tags
      }
    )

    (map-insert permission-ledger
      { item-id: new-item-id, accessor-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (var-set registry-item-count new-item-id)
    (ok new-item-id)
  )
)

(define-public (add-to-tracked-items (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (has-view-access item-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (not (is-tracked-by-user item-id tx-sender)) ERR_ALREADY_TRACKED)

    (map-insert tracking-preferences
      { tracker-address: tx-sender, item-id: item-id }
      {
        tracked-at-block: block-height,
        last-updated-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-tracked-items (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-tracked-by-user item-id tx-sender) ERR_NOT_TRACKED)

    (map-delete tracking-preferences { tracker-address: tx-sender, item-id: item-id })
    (ok true)
  )
)

(define-public (grant-access-permission (item-id uint) (target-address principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-item-custodian item-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_AUTH_FAILED)

    (map-set permission-ledger
      { item-id: item-id, accessor-address: target-address }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access-permission (item-id uint) (target-address principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
      (access-data (unwrap! (map-get? permission-ledger { item-id: item-id, accessor-address: target-address }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-item-custodian item-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_AUTH_FAILED)

    (map-delete permission-ledger { item-id: item-id, accessor-address: target-address })
    (if (is-tracked-by-user item-id target-address)
      (map-delete tracking-preferences { tracker-address: target-address, item-id: item-id })
      true
    )
    (ok true)
  )
)

(define-public (transfer-custodianship (item-id uint) (new-custodian principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-item-custodian item-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_AUTH_FAILED)
    (asserts! (is-principal-valid new-custodian) ERR_PRINCIPAL_INVALID)

    (map-set collection-registry
      { item-id: item-id }
      (merge item-data { custodian-address: new-custodian })
    )

    (map-set permission-ledger
      { item-id: item-id, accessor-address: new-custodian }
      {
        access-granted: true,
        granted-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (update-item-details (item-id uint) (new-name (string-ascii 64)) (new-mass uint) 
                                     (new-sector (string-ascii 32)) (new-metadata (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-eq (get custodian-address item-data) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-name) u65) ERR_NAME_INVALID)
    (asserts! (> new-mass u0) ERR_SIZE_INVALID)
    (asserts! (< new-mass u1000000000) ERR_SIZE_INVALID)
    (asserts! (> (len new-sector) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-sector) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-metadata) u0) ERR_NAME_INVALID)
    (asserts! (< (len new-metadata) u129) ERR_NAME_INVALID)
    (asserts! (are-tags-valid new-tags) ERR_NAME_INVALID)

    (map-set collection-registry
      { item-id: item-id }
      (merge item-data { 
        item-name: new-name, 
        mass-value: new-mass, 
        origin-sector: new-sector, 
        metadata-info: new-metadata, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (delete-registry-item (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-eq (get custodian-address item-data) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete collection-registry { item-id: item-id })
    (ok true)
  )
)

(define-public (validate-with-token (item-id uint) (token-value uint) (operation-name (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
      (access-data (unwrap! (map-get? permission-ledger { item-id: item-id, accessor-address: tx-sender }) ERR_NO_PERMISSION))
      (hash-result (+ item-id block-height (get mass-value item-data)))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (has-view-access item-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len operation-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation-name) u33) ERR_NAME_INVALID)
    (asserts! (> token-value u0) ERR_AUTH_FAILED)

    (asserts! (is-eq (mod hash-result u1000) (mod token-value u1000)) ERR_AUTH_FAILED)

    (map-set permission-ledger
      { item-id: item-id, accessor-address: tx-sender }
      (merge access-data { grant-block-height: block-height })
    )

    (ok hash-result)
  )
)

(define-public (create-audit-log (item-id uint) (action-type (string-ascii 32)) (log-notes (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (has-view-access item-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len action-type) u0) ERR_NAME_INVALID)
    (asserts! (< (len action-type) u33) ERR_NAME_INVALID)
    (asserts! (> (len log-notes) u0) ERR_NAME_INVALID)
    (asserts! (< (len log-notes) u97) ERR_NAME_INVALID)

    (map-set permission-ledger
      { item-id: item-id, accessor-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (verify-item-integrity (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
      (custodian-access (map-get? permission-ledger { item-id: item-id, accessor-address: (get custodian-address item-data) }))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-item-custodian item-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some custodian-access) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get item-name item-data)) u0) (< (len (get item-name item-data)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get mass-value item-data) u0) (< (get mass-value item-data) u1000000000)) ERR_SIZE_INVALID)
    (asserts! (and (> (len (get origin-sector item-data)) u0) (< (len (get origin-sector item-data)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get metadata-info item-data)) u0) (< (len (get metadata-info item-data)) u129)) ERR_NAME_INVALID)
    (asserts! (are-tags-valid (get category-tags item-data)) ERR_NAME_INVALID)

    (ok true)
  )
)

(define-public (emergency-custodian-override (item-id uint) (new-custodian principal) (reason-text (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_NOT_AUTHORIZED)
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-principal-valid new-custodian) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len reason-text) u0) ERR_NAME_INVALID)
    (asserts! (< (len reason-text) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq new-custodian (get custodian-address item-data))) ERR_AUTH_FAILED)

    (map-set collection-registry
      { item-id: item-id }
      (merge item-data { custodian-address: new-custodian })
    )

    (map-set permission-ledger
      { item-id: item-id, accessor-address: new-custodian }
      {
        access-granted: true,
        granted-by: CONTRACT_DEPLOYER,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-permissions (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry { item-id: item-id }) ERR_ITEM_ABSENT))
    )
    (asserts! (does-item-exist item-id) ERR_ITEM_ABSENT)
    (asserts! (is-item-custodian item-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set permission-ledger
      { item-id: item-id, accessor-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)


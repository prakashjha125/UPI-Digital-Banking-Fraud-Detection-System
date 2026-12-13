/* =====================================================================
   UPI & DIGITAL BANKING FRAUD DETECTION SYSTEM  (MySQL 8.0+)
   ---------------------------------------------------------------------
   Run:  mysql -u root -p < upi_fraud_detection.sql
   Skills: ACID transactions, Triggers, Stored Procedures, CHECK
           constraints, Composite Indexes, Views
   ===================================================================== */

DROP DATABASE IF EXISTS upi_fraud_db;
CREATE DATABASE upi_fraud_db CHARACTER SET utf8mb4;
USE upi_fraud_db;

-- =====================================================================
-- 1. TABLES  (CHECK constraints + foreign keys = data integrity)
-- =====================================================================

CREATE TABLE cities (
    city_id    INT AUTO_INCREMENT PRIMARY KEY,
    city_name  VARCHAR(50)   NOT NULL UNIQUE,
    latitude   DECIMAL(9,6)  NOT NULL,
    longitude  DECIMAL(9,6)  NOT NULL,
    CONSTRAINT chk_lat CHECK (latitude  BETWEEN -90  AND 90),
    CONSTRAINT chk_lon CHECK (longitude BETWEEN -180 AND 180)
) ENGINE=InnoDB;

CREATE TABLE accounts (
    account_id   INT AUTO_INCREMENT PRIMARY KEY,
    holder_name  VARCHAR(100)  NOT NULL,
    upi_id       VARCHAR(60)   NOT NULL UNIQUE,
    balance      DECIMAL(15,2) NOT NULL DEFAULT 0.00,
    status       ENUM('ACTIVE','FROZEN','CLOSED') NOT NULL DEFAULT 'ACTIVE',
    created_at   TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_balance_non_negative CHECK (balance >= 0),
    CONSTRAINT chk_upi_format CHECK (upi_id LIKE '%@%')
) ENGINE=InnoDB;

CREATE TABLE transactions (
    txn_id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    sender_account_id    INT           NOT NULL,
    receiver_account_id  INT           NOT NULL,
    amount               DECIMAL(15,2) NOT NULL,
    city_id              INT           NOT NULL,     -- city from where txn was made
    txn_time             DATETIME      NOT NULL,
    status               ENUM('SUCCESS','FAILED') NOT NULL DEFAULT 'SUCCESS',
    CONSTRAINT chk_amount_positive  CHECK (amount > 0),
    CONSTRAINT chk_amount_limit     CHECK (amount <= 1000000),   -- 10 lakh per txn
    CONSTRAINT chk_not_self         CHECK (sender_account_id <> receiver_account_id),
    CONSTRAINT fk_txn_sender   FOREIGN KEY (sender_account_id)   REFERENCES accounts(account_id),
    CONSTRAINT fk_txn_receiver FOREIGN KEY (receiver_account_id) REFERENCES accounts(account_id),
    CONSTRAINT fk_txn_city     FOREIGN KEY (city_id)             REFERENCES cities(city_id),

    -- COMPOSITE INDEXES for fast fraud-rule lookups
    INDEX idx_sender_time      (sender_account_id, txn_time),
    INDEX idx_sender_amt_time  (sender_account_id, amount, txn_time),
    INDEX idx_receiver_time    (receiver_account_id, txn_time)
) ENGINE=InnoDB;

CREATE TABLE fraud_alerts (
    alert_id    BIGINT AUTO_INCREMENT PRIMARY KEY,
    account_id  INT          NOT NULL,
    txn_id      BIGINT       NOT NULL,
    rule_code   VARCHAR(30)  NOT NULL,
    severity    ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    details     VARCHAR(255) NOT NULL,
    reviewed    BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alert_account FOREIGN KEY (account_id) REFERENCES accounts(account_id),
    CONSTRAINT fk_alert_txn     FOREIGN KEY (txn_id)     REFERENCES transactions(txn_id),
    INDEX idx_alert_account_time (account_id, created_at),
    INDEX idx_alert_rule_sev     (rule_code, severity, reviewed)
) ENGINE=InnoDB;

-- =====================================================================
-- 2. HELPER FUNCTION : Haversine distance in KM between two lat/lon
-- =====================================================================
DELIMITER $$

CREATE FUNCTION fn_distance_km(lat1 DOUBLE, lon1 DOUBLE, lat2 DOUBLE, lon2 DOUBLE)
RETURNS DOUBLE
DETERMINISTIC
BEGIN
    RETURN 6371 * 2 * ASIN(SQRT(
        POW(SIN(RADIANS(lat2 - lat1) / 2), 2) +
        COS(RADIANS(lat1)) * COS(RADIANS(lat2)) *
        POW(SIN(RADIANS(lon2 - lon1) / 2), 2)
    ));
END$$

-- =====================================================================
-- 3. TRIGGERS
-- =====================================================================

-- 3a. Ledger immutability: transactions can never be edited or deleted
CREATE TRIGGER trg_txn_no_update BEFORE UPDATE ON transactions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Ledger is immutable: UPDATE not allowed on transactions';
END$$

CREATE TRIGGER trg_txn_no_delete BEFORE DELETE ON transactions
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Ledger is immutable: DELETE not allowed on transactions';
END$$

-- 3b. FRAUD ENGINE: runs automatically after every inserted transaction
CREATE TRIGGER trg_fraud_after_txn AFTER INSERT ON transactions
FOR EACH ROW
BEGIN
    DECLARE v_cnt        INT      DEFAULT 0;
    DECLARE v_prev_city  INT      DEFAULT NULL;
    DECLARE v_prev_time  DATETIME DEFAULT NULL;
    DECLARE v_lat1 DOUBLE; DECLARE v_lon1 DOUBLE;
    DECLARE v_lat2 DOUBLE; DECLARE v_lon2 DOUBLE;
    DECLARE v_dist  DOUBLE;
    DECLARE v_hours DOUBLE;
    DECLARE v_speed DOUBLE;
    DECLARE v_c1 VARCHAR(50); DECLARE v_c2 VARCHAR(50);

    IF NEW.status = 'SUCCESS' THEN

        -- RULE 1 : VELOCITY  -> 3+ high-value (>= Rs 10,000) transfers in 5 minutes
        IF NEW.amount >= 10000 THEN
            SELECT COUNT(*) INTO v_cnt
            FROM transactions
            WHERE sender_account_id = NEW.sender_account_id
              AND amount >= 10000
              AND status = 'SUCCESS'
              AND txn_time BETWEEN NEW.txn_time - INTERVAL 5 MINUTE AND NEW.txn_time;

            IF v_cnt >= 3 THEN
                INSERT INTO fraud_alerts (account_id, txn_id, rule_code, severity, details)
                VALUES (NEW.sender_account_id, NEW.txn_id, 'HIGH_VELOCITY', 'HIGH',
                        CONCAT(v_cnt, ' transfers >= Rs 10000 within 5 minutes'));
            END IF;
        END IF;

        -- RULE 2 : IMPOSSIBLE TRAVEL -> different city, speed > 900 km/h
        SELECT city_id, txn_time INTO v_prev_city, v_prev_time
        FROM transactions
        WHERE sender_account_id = NEW.sender_account_id
          AND txn_id <> NEW.txn_id
          AND status = 'SUCCESS'
          AND txn_time <= NEW.txn_time
        ORDER BY txn_time DESC, txn_id DESC
        LIMIT 1;

        IF v_prev_city IS NOT NULL AND v_prev_city <> NEW.city_id THEN
            SELECT latitude, longitude, city_name INTO v_lat1, v_lon1, v_c1 FROM cities WHERE city_id = v_prev_city;
            SELECT latitude, longitude, city_name INTO v_lat2, v_lon2, v_c2 FROM cities WHERE city_id = NEW.city_id;

            SET v_dist  = fn_distance_km(v_lat1, v_lon1, v_lat2, v_lon2);
            SET v_hours = GREATEST(TIMESTAMPDIFF(SECOND, v_prev_time, NEW.txn_time), 1) / 3600;
            SET v_speed = v_dist / v_hours;

            IF v_speed > 900 THEN   -- faster than a commercial flight
                INSERT INTO fraud_alerts (account_id, txn_id, rule_code, severity, details)
                VALUES (NEW.sender_account_id, NEW.txn_id, 'IMPOSSIBLE_TRAVEL', 'CRITICAL',
                        CONCAT(v_c1, ' -> ', v_c2, ': ', ROUND(v_dist), ' km in ',
                               ROUND(v_hours * 60, 1), ' min (', ROUND(v_speed), ' km/h)'));

                -- auto-freeze the account until manual review
                UPDATE accounts SET status = 'FROZEN' WHERE account_id = NEW.sender_account_id;
            END IF;
        END IF;

        -- RULE 3 : VERY HIGH SINGLE TRANSFER (>= Rs 2,00,000)
        IF NEW.amount >= 200000 THEN
            INSERT INTO fraud_alerts (account_id, txn_id, rule_code, severity, details)
            VALUES (NEW.sender_account_id, NEW.txn_id, 'LARGE_TRANSFER', 'MEDIUM',
                    CONCAT('Single transfer of Rs ', NEW.amount));
        END IF;
    END IF;
END$$

-- =====================================================================
-- 4. STORED PROCEDURE : ACID money transfer
-- =====================================================================
CREATE PROCEDURE sp_transfer_money(
    IN  p_sender    INT,
    IN  p_receiver  INT,
    IN  p_amount    DECIMAL(15,2),
    IN  p_city_id   INT,
    IN  p_txn_time  DATETIME,          -- pass NULL to use NOW()
    OUT p_status    VARCHAR(10),
    OUT p_message   VARCHAR(255)
)
proc: BEGIN
    DECLARE v_dummy    INT;
    DECLARE v_balance  DECIMAL(15,2);
    DECLARE v_s_status VARCHAR(10);
    DECLARE v_r_status VARCHAR(10);
    DECLARE v_txn_id   BIGINT;
    DECLARE v_alerts   INT DEFAULT 0;
    DECLARE v_time     DATETIME;
    DECLARE v_err      TEXT;

    -- Any SQL error (CHECK violation, FK failure, deadlock...) => ROLLBACK
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        GET DIAGNOSTICS CONDITION 1 v_err = MESSAGE_TEXT;
        ROLLBACK;
        SET p_status  = 'FAILED';
        SET p_message = CONCAT('Rolled back: ', v_err);
    END;

    SET v_time = IFNULL(p_txn_time, NOW());

    START TRANSACTION;

    -- Lock both rows in a fixed order (lower id first) => avoids deadlocks
    SELECT account_id INTO v_dummy FROM accounts WHERE account_id = LEAST(p_sender, p_receiver)    FOR UPDATE;
    SELECT account_id INTO v_dummy FROM accounts WHERE account_id = GREATEST(p_sender, p_receiver) FOR UPDATE;

    SELECT balance, status INTO v_balance, v_s_status FROM accounts WHERE account_id = p_sender;
    SELECT status          INTO v_r_status            FROM accounts WHERE account_id = p_receiver;

    IF v_s_status IS NULL OR v_r_status IS NULL THEN
        ROLLBACK;
        SET p_status = 'FAILED'; SET p_message = 'Sender or receiver account not found';
        LEAVE proc;
    END IF;

    IF v_s_status <> 'ACTIVE' THEN
        ROLLBACK;
        SET p_status = 'FAILED'; SET p_message = CONCAT('Sender account is ', v_s_status);
        LEAVE proc;
    END IF;

    IF v_r_status = 'CLOSED' THEN
        ROLLBACK;
        SET p_status = 'FAILED'; SET p_message = 'Receiver account is closed';
        LEAVE proc;
    END IF;

    IF v_balance < p_amount THEN
        ROLLBACK;
        SET p_status = 'FAILED'; SET p_message = 'Insufficient balance';
        LEAVE proc;
    END IF;

    -- Debit + Credit + Ledger entry : all-or-nothing
    UPDATE accounts SET balance = balance - p_amount WHERE account_id = p_sender;
    UPDATE accounts SET balance = balance + p_amount WHERE account_id = p_receiver;

    INSERT INTO transactions (sender_account_id, receiver_account_id, amount, city_id, txn_time, status)
    VALUES (p_sender, p_receiver, p_amount, p_city_id, v_time, 'SUCCESS');
    SET v_txn_id = LAST_INSERT_ID();

    COMMIT;

    -- Fraud trigger has already fired; report if anything was flagged
    SELECT COUNT(*) INTO v_alerts FROM fraud_alerts WHERE txn_id = v_txn_id;

    SET p_status = 'SUCCESS';
    IF v_alerts > 0 THEN
        SET p_message = CONCAT('Txn ', v_txn_id, ' completed but FLAGGED (', v_alerts, ' alert(s))');
    ELSE
        SET p_message = CONCAT('Txn ', v_txn_id, ' completed');
    END IF;
END$$

-- Analyst action: review alert and unfreeze account if it was a false positive
CREATE PROCEDURE sp_review_alert(IN p_alert_id BIGINT, IN p_unfreeze BOOLEAN)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;
        UPDATE fraud_alerts SET reviewed = TRUE WHERE alert_id = p_alert_id;
        IF p_unfreeze THEN
            UPDATE accounts a
            JOIN fraud_alerts f ON f.account_id = a.account_id
            SET a.status = 'ACTIVE'
            WHERE f.alert_id = p_alert_id AND a.status = 'FROZEN';
        END IF;
    COMMIT;
END$$

DELIMITER ;

-- =====================================================================
-- 5. VIEWS
-- =====================================================================
CREATE VIEW v_open_alerts AS
SELECT f.alert_id, a.holder_name, a.upi_id, a.status AS account_status,
       f.rule_code, f.severity, f.details, f.txn_id, f.created_at
FROM fraud_alerts f
JOIN accounts a ON a.account_id = f.account_id
WHERE f.reviewed = FALSE
ORDER BY FIELD(f.severity,'CRITICAL','HIGH','MEDIUM','LOW'), f.created_at DESC;

-- =====================================================================
-- 6. SAMPLE DATA
-- =====================================================================
INSERT INTO cities (city_name, latitude, longitude) VALUES
('Delhi',     28.613900, 77.209000),
('Mumbai',    19.076000, 72.877700),
('Bengaluru', 12.971600, 77.594600),
('Kolkata',   22.572600, 88.363900),
('Chennai',   13.082700, 80.270700),
('Ludhiana',  30.900100, 75.857300);

INSERT INTO accounts (holder_name, upi_id, balance) VALUES
('Rahul Sharma', 'rahul@upi',  1000000.00),   -- 1
('Priya Singh',  'priya@upi',  1000000.00),   -- 2
('Amit Verma',   'amit@upi',     50000.00),   -- 3
('Neha Gupta',   'neha@upi',     20000.00);   -- 4

-- =====================================================================
-- 7. DEMO / TEST SCENARIOS
-- =====================================================================

-- Test 1: Normal transfer (no alert)
CALL sp_transfer_money(1, 3, 2000.00, 1, '2026-12-13 09:00:00', @st, @msg);
SELECT 'TEST 1 - Normal transfer' AS test, @st AS status, @msg AS message;

-- Test 2: Insufficient balance -> ROLLBACK, no change
CALL sp_transfer_money(4, 3, 99999.00, 1, '2026-12-13 09:05:00', @st, @msg);
SELECT 'TEST 2 - Insufficient balance' AS test, @st AS status, @msg AS message;

-- Test 3: HIGH VELOCITY -> 3 transfers of Rs 15,000 within 3 minutes (Priya, same city)
CALL sp_transfer_money(2, 3, 15000.00, 1, '2026-12-13 11:00:00', @st, @msg);
CALL sp_transfer_money(2, 4, 15000.00, 1, '2026-12-13 11:01:00', @st, @msg);
CALL sp_transfer_money(2, 3, 15000.00, 1, '2026-12-13 11:02:00', @st, @msg);
SELECT 'TEST 3 - Velocity attack' AS test, @st AS status, @msg AS message;

-- Test 4: IMPOSSIBLE TRAVEL -> Delhi at 10:00, Mumbai at 10:10 (~1150 km in 10 min)
CALL sp_transfer_money(1, 4, 500.00, 1, '2026-12-13 10:00:00', @st, @msg);   -- Delhi
CALL sp_transfer_money(1, 4, 500.00, 2, '2026-12-13 10:10:00', @st, @msg);   -- Mumbai
SELECT 'TEST 4 - Impossible travel' AS test, @st AS status, @msg AS message;

-- Test 5: Frozen account cannot transact (Rahul got frozen in Test 4)
CALL sp_transfer_money(1, 3, 100.00, 1, '2026-12-13 12:00:00', @st, @msg);
SELECT 'TEST 5 - Frozen account' AS test, @st AS status, @msg AS message;

-- Test 6: Ledger immutability (uncomment to see the error)
-- UPDATE transactions SET amount = 1 WHERE txn_id = 1;
-- DELETE FROM transactions WHERE txn_id = 1;

-- Test 7: CHECK constraint (uncomment to see the error)
-- UPDATE accounts SET balance = -500 WHERE account_id = 3;

-- =====================================================================
-- 8. REPORTS
-- =====================================================================
SELECT * FROM v_open_alerts;

SELECT account_id, holder_name, balance, status FROM accounts;

SELECT txn_id, sender_account_id AS sender, receiver_account_id AS receiver,
       amount, city_id, txn_time
FROM transactions ORDER BY txn_time;

-- Confirm composite index is used for the velocity query
EXPLAIN SELECT COUNT(*) FROM transactions
WHERE sender_account_id = 2 AND amount >= 10000
  AND txn_time BETWEEN '2026-12-13 10:58:00' AND '2026-12-13 11:02:00';

-- Sanity check: total money in system must never change (ACID consistency)
SELECT SUM(balance) AS total_money_in_system FROM accounts;   -- should be 2,070,000.00

-- Release a false-positive (example):
-- CALL sp_review_alert(1, TRUE);

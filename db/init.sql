CREATE DATABASE IF NOT EXISTS buspp_portal CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE buspp_portal;

CREATE TABLE schools (
    id INT AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(16) NOT NULL UNIQUE,
    name VARCHAR(150) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE departments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    school_id INT NOT NULL,
    code VARCHAR(16) NOT NULL,
    name VARCHAR(150) NOT NULL,
    UNIQUE KEY uq_school_dept (school_id, code),
    FOREIGN KEY (school_id) REFERENCES schools(id) ON DELETE RESTRICT
);

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    staff_id VARCHAR(32) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(150) UNIQUE,
    school_id INT NULL,
    role ENUM('SUPER_ADMIN', 'COORDINATOR', 'LECTURER') NOT NULL DEFAULT 'LECTURER',
    pin_hash VARCHAR(255) NOT NULL,
    must_change_pin BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (school_id) REFERENCES schools(id) ON DELETE SET NULL
);

CREATE TABLE project_groups (
    id INT AUTO_INCREMENT PRIMARY KEY,
    school_id INT NOT NULL,
    department_id INT NOT NULL,
    group_code VARCHAR(32) NOT NULL UNIQUE,
    project_title VARCHAR(255) DEFAULT 'Untitled FYP Project',
    supervisor_id INT NOT NULL,
    assessor1_id INT NULL,
    assessor2_id INT NULL,
    venue VARCHAR(100) NULL,
    defense_slot DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (school_id) REFERENCES schools(id),
    FOREIGN KEY (department_id) REFERENCES departments(id),
    FOREIGN KEY (supervisor_id) REFERENCES users(id),
    FOREIGN KEY (assessor1_id) REFERENCES users(id),
    FOREIGN KEY (assessor2_id) REFERENCES users(id)
);

CREATE TABLE students (
    id INT AUTO_INCREMENT PRIMARY KEY,
    matric_no VARCHAR(32) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    school_id INT NOT NULL,
    department_id INT NOT NULL,
    group_id INT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (school_id) REFERENCES schools(id),
    FOREIGN KEY (department_id) REFERENCES departments(id),
    FOREIGN KEY (group_id) REFERENCES project_groups(id) ON DELETE SET NULL
);

CREATE TABLE scores (
    id INT AUTO_INCREMENT PRIMARY KEY,
    student_id INT NOT NULL,
    group_id INT NOT NULL,
    assessor_id INT NOT NULL,
    role_type ENUM('SUPERVISOR', 'ASSESSOR_1', 'ASSESSOR_2') NOT NULL,
    score_value DECIMAL(5,2) NOT NULL CHECK (score_value BETWEEN 0 AND 100),
    remarks TEXT NULL,
    submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_student_assessor (student_id, assessor_id),
    FOREIGN KEY (student_id) REFERENCES students(id),
    FOREIGN KEY (group_id) REFERENCES project_groups(id),
    FOREIGN KEY (assessor_id) REFERENCES users(id)
);

CREATE TABLE audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor_staff_id VARCHAR(32) NOT NULL,
    actor_name VARCHAR(150) NOT NULL,
    actor_role VARCHAR(32) NOT NULL,
    school_code VARCHAR(16) NULL,
    action_type VARCHAR(64) NOT NULL,
    target_ref VARCHAR(100) NULL,
    before_state JSON NULL,
    after_state JSON NULL,
    ip_address VARCHAR(45) NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMP(3) DEFAULT CURRENT_TIMESTAMP(3)
);

-- Seed Initial Schools
INSERT INTO schools (code, name) VALUES
    ('SOC', 'School of Computing'),
    ('SOE', 'School of Engineering'),
    ('SMS', 'School of Management Sciences'),
    ('SBAS', 'School of Basic & Applied Sciences');

-- Seed Default Departments
INSERT INTO departments (school_id, code, name) VALUES
    (1, 'IFT', 'Information Technology'),
    (1, 'CSC', 'Computer Science'),
    (1, 'SENG', 'Software Engineering'),
    (2, 'EEE', 'Electrical & Electronics Engineering'),
    (3, 'ACC', 'Accounting'),
    (4, 'BIO', 'Basic & Applied Sciences');

-- Prevent application user from altering or deleting audit logs
REVOKE UPDATE, DELETE ON buspp_portal.audit_logs FROM 'buspp_app'@'%';
GRANT SELECT, INSERT ON buspp_portal.audit_logs TO 'buspp_app'@'%';
FLUSH PRIVILEGES;

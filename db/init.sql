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
    office_hours VARCHAR(150) NULL,
    school_id INT NULL,
    department_id INT NULL,
    role ENUM('SUPER_ADMIN', 'COORDINATOR', 'LECTURER') NOT NULL DEFAULT 'LECTURER',
    pin_hash VARCHAR(255) NOT NULL,
    must_change_pin BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (school_id) REFERENCES schools(id) ON DELETE SET NULL,
    FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE SET NULL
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
    has_external_examiner BOOLEAN NOT NULL DEFAULT FALSE,
    external_score DECIMAL(5,2) NULL CHECK (external_score BETWEEN 0 AND 100),
    proposal_venue VARCHAR(120) NULL,
    proposal_slot VARCHAR(80) NULL,
    proposal_status ENUM('Not Scheduled', 'Upcoming', 'Completed') DEFAULT 'Not Scheduled',
    final_venue VARCHAR(120) NULL,
    final_slot VARCHAR(80) NULL,
    final_status ENUM('Not Scheduled', 'Upcoming', 'Completed') DEFAULT 'Not Scheduled',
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
    email VARCHAR(150) NULL,
    phone VARCHAR(30) NULL,
    school_id INT NOT NULL,
    department_id INT NOT NULL,
    group_id INT NULL,
    pin_hash VARCHAR(255) NOT NULL,
    must_change_pin BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (school_id) REFERENCES schools(id),
    FOREIGN KEY (department_id) REFERENCES departments(id),
    FOREIGN KEY (group_id) REFERENCES project_groups(id) ON DELETE SET NULL
);

CREATE TABLE scores (
    id INT AUTO_INCREMENT PRIMARY KEY,
    group_id INT NOT NULL,
    assessor_id INT NOT NULL,
    stage ENUM('PROPOSAL', 'FINAL') NOT NULL,
    pres_score DECIMAL(4,2) NOT NULL CHECK (pres_score BETWEEN 0 AND 20),
    tech_score DECIMAL(4,2) NOT NULL CHECK (tech_score BETWEEN 0 AND 40),
    doc_score DECIMAL(4,2) NOT NULL CHECK (doc_score BETWEEN 0 AND 20),
    qa_score DECIMAL(4,2) NOT NULL CHECK (qa_score BETWEEN 0 AND 20),
    total_score DECIMAL(5,2) NOT NULL CHECK (total_score BETWEEN 0 AND 100),
    submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_group_assessor_stage (group_id, assessor_id, stage),
    FOREIGN KEY (group_id) REFERENCES project_groups(id) ON DELETE CASCADE,
    FOREIGN KEY (assessor_id) REFERENCES users(id)
);

CREATE TABLE audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    actor_id VARCHAR(32) NOT NULL,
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

INSERT INTO schools (code, name) VALUES
    ('SOC', 'School of Computing'),
    ('SOE', 'School of Engineering'),
    ('SMS', 'School of Management Sciences'),
    ('SBAS', 'School of Basic & Applied Sciences');

INSERT INTO departments (school_id, code, name) VALUES
    (1, 'IFT', 'Information Technology'),
    (1, 'CSC', 'Computer Science'),
    (1, 'SENG', 'Software Engineering'),
    (2, 'EEE', 'Electrical & Electronics Engineering'),
    (3, 'ACC', 'Accounting'),
    (4, 'BIO', 'Basic & Applied Sciences');

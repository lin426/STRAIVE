<?php
session_start();
require_once 'db.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Trim whitespace to prevent "hidden space" login errors
    $login_input = trim($_POST['username']);
    $password_input = trim($_POST['password']); 

    // Search for the user
    $sql = "SELECT id, username, email, password, full_name FROM users WHERE username = ? OR email = ? LIMIT 1";
    $stmt = $conn->prepare($sql);
    $stmt->bind_param("ss", $login_input, $login_input);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($row = $result->fetch_assoc()) {
        // VERIFY PASSWORD
        // Note: This only works if you used password_hash() to save the password!
        if (password_verify($password_input, $row['password'])) {
            
            // Regenerate session ID for security (prevents session fixation)
            session_regenerate_id(true);

            $_SESSION['user_id'] = $row['id'];
            $_SESSION['username'] = $row['username'];
            $_SESSION['full_name'] = $row['full_name'];
            
            header("Location: index.php");
            exit();
        } else {
            header("Location: login.php?error=invalid_credentials");
            exit();
        }
    } else {
        header("Location: login.php?error=user_not_found");
        exit();
    }
}
?>
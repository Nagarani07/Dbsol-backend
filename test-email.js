
import dotenv from "dotenv";
import nodemailer from "nodemailer";

dotenv.config();

console.log("DBSOL Nodemailer Test Started");

async function testEmail() {
    try {
        console.log("Checking email credentials...");

        console.log(
            "Email User:",
            process.env.EMAIL_USER ? "Available" : "Missing"
        );

        console.log(
            "Email Password:",
            process.env.EMAIL_PASS ? "Available" : "Missing"
        );

        const transporter = nodemailer.createTransport({
            service: "gmail",
            auth: {
                user: process.env.EMAIL_USER,
                pass: process.env.EMAIL_PASS
            }
        });
        console.log("Connecting to Gmail SMTP...");

        await transporter.verify();

        console.log("SUCCESS: Gmail SMTP Connected!");

        const result = await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: process.env.EMAIL_USER,
            subject: "DBSOL Nodemailer Test",
            text: "Your company website email integration is working!"
        });

        console.log("SUCCESS: Test Email Sent!");
        console.log("Message ID:", result.messageId);

    } catch (error) {
        console.error("EMAIL ERROR:", error);
    }
}

testEmail();


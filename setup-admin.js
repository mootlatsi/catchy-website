
const fs = require("fs");
const readline = require("readline/promises");
const bcrypt = require("bcryptjs");

async function setup() {
    const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout
    });

    try {
        const email = (await rl.question("Enter your CATCHY admin email: "))
            .trim().toLowerCase();

        const password = await rl.question("Create your admin password: ");

        if (!email.includes("@") || password.length < 12) {
            throw new Error(
                "Enter a valid email and a password of at least 12 characters."
            );
        }

        const hash = await bcrypt.hash(password, 12);
        const envPath = ".env";
        let content = fs.readFileSync(envPath, "utf8");

        function setValue(key, value) {
            const line = new RegExp("^" + key + "=.*$", "m");

            if (line.test(content)) {
                content = content.replace(line, key + "=" + value);
            } else {
                content += "\n" + key + "=" + value;
            }
        }

        setValue("ADMIN_EMAIL", email);
        setValue("ADMIN_PASSWORD_HASH", hash);

        fs.writeFileSync(envPath, content);

        console.log("\nCATCHY administrator credentials saved securely.");
    } catch (error) {
        console.log("\nSetup error: " + error.message);
        process.exitCode = 1;
    } finally {
        rl.close();
    }
}

setup();

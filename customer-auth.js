
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { rateLimit } = require("express-rate-limit");

const router = express.Router();

const CUSTOMER_FILE = path.join(__dirname, "data", "customers.json");
const COOKIE_NAME = "catchy_customer_session";
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;

const encryptionKeyText = process.env.DATA_ENCRYPTION_KEY || "";

if (!/^[a-fA-F0-9]{64}$/.test(encryptionKeyText)) {
    throw new Error("DATA_ENCRYPTION_KEY must contain exactly 64 hexadecimal characters.");
}

if (!process.env.JWT_SECRET) {
    throw new Error("JWT_SECRET is not configured.");
}

const encryptionKey = Buffer.from(encryptionKeyText, "hex");

// --------------------------------------------------
// CUSTOMER DATA STORAGE
// --------------------------------------------------

fs.mkdirSync(path.dirname(CUSTOMER_FILE), { recursive: true });

if (!fs.existsSync(CUSTOMER_FILE)) {
    fs.writeFileSync(CUSTOMER_FILE, "[]");
}

function readCustomers() {
    try {
        const data = JSON.parse(fs.readFileSync(CUSTOMER_FILE, "utf8"));
        return Array.isArray(data) ? data : [];
    } catch (error) {
        console.error("Could not read customer records:", error);
        throw new Error("Customer records are temporarily unavailable.");
    }
}

function saveCustomers(customers) {
    fs.writeFileSync(CUSTOMER_FILE, JSON.stringify(customers, null, 2));
}

// --------------------------------------------------
// ENCRYPTION
// --------------------------------------------------

function encrypt(value) {
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv(
        "aes-256-gcm",
        encryptionKey,
        iv
    );

    const encrypted = Buffer.concat([
        cipher.update(String(value), "utf8"),
        cipher.final()
    ]);

    return {
        iv: iv.toString("hex"),
        tag: cipher.getAuthTag().toString("hex"),
        data: encrypted.toString("hex")
    };
}

function decrypt(value) {
    const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        encryptionKey,
        Buffer.from(value.iv, "hex")
    );

    decipher.setAuthTag(Buffer.from(value.tag, "hex"));

    const decrypted = Buffer.concat([
        decipher.update(Buffer.from(value.data, "hex")),
        decipher.final()
    ]);

    return decrypted.toString("utf8");
}

function emailLookup(email) {
    return crypto
        .createHmac("sha256", encryptionKey)
        .update(email.trim().toLowerCase())
        .digest("hex");
}

// --------------------------------------------------
// CUSTOMER ADDRESS HELPERS
// --------------------------------------------------

function getCustomerAddresses(customer) {
    if (!customer.encryptedAddresses) {
        return [];
    }

    const addresses = JSON.parse(
        decrypt(customer.encryptedAddresses)
    );

    if (!Array.isArray(addresses)) {
        throw new Error("Invalid customer address records.");
    }

    return addresses;
}

function saveCustomerAddresses(customer, addresses) {
    customer.encryptedAddresses = encrypt(
        JSON.stringify(addresses)
    );
}

function cleanAddressInput(body) {
    const allowedLabels = ["Home", "Work", "Other"];

    const address = {
        label: String(body.label || "").trim(),
        recipient: String(body.recipient || "").trim(),
        phone: String(body.phone || "").trim(),
        street: String(body.street || "").trim(),
        suburb: String(body.suburb || "").trim(),
        city: String(body.city || "").trim(),
        province: String(body.province || "").trim(),
        postalCode: String(body.postalCode || "").trim(),
        instructions: String(body.instructions || "").trim()
    };

    if (!allowedLabels.includes(address.label)) {
        throw new Error("Choose Home, Work or Other as the address name.");
    }

    const requiredFields = [
        ["recipient", 100, "Enter the recipient's full name."],
        ["phone", 30, "Enter a contact number."],
        ["street", 200, "Enter the street address and house number."],
        ["suburb", 100, "Enter the suburb or township."],
        ["city", 100, "Enter the city or town."],
        ["province", 50, "Select a province."]
    ];

    for (const [field, maxLength, message] of requiredFields) {
        if (!address[field]) {
            throw new Error(message);
        }

        if (address[field].length > maxLength) {
            throw new Error("One or more address fields are too long.");
        }
    }

    if (address.phone.length < 7) {
        throw new Error("Enter a valid contact number.");
    }

    const provinces = [
        "Eastern Cape",
        "Free State",
        "Gauteng",
        "KwaZulu-Natal",
        "Limpopo",
        "Mpumalanga",
        "North West",
        "Northern Cape",
        "Western Cape"
    ];

    if (!provinces.includes(address.province)) {
        throw new Error("Select a valid South African province.");
    }

    if (address.postalCode.length > 10) {
        throw new Error("The postal code is too long.");
    }

    if (address.instructions.length > 500) {
        throw new Error("Delivery instructions are too long.");
    }

    return address;
}

// --------------------------------------------------
// CUSTOMER SESSIONS
// --------------------------------------------------

function getCustomerSession(req) {
    const token = req.cookies?.[COOKIE_NAME];

    if (!token) return null;

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        return decoded.role === "customer" ? decoded : null;
    } catch {
        return null;
    }
}

function requireCustomer(req, res, next) {
    const customer = getCustomerSession(req);

    if (!customer) {
        return res.status(401).json({
            error: "Please sign in to continue."
        });
    }

    req.customer = customer;
    next();
}

function createCustomerSession(res, customer) {
    const token = jwt.sign(
        {
            role: "customer",
            customerId: customer.id
        },
        process.env.JWT_SECRET,
        { expiresIn: "7d" }
    );

    res.cookie(COOKIE_NAME, token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: SESSION_DURATION,
        path: "/"
    });
}

// --------------------------------------------------
// RATE LIMITING
// --------------------------------------------------

const customerLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        error: "Too many attempts. Please try again later."
    }
});

const customerRegisterLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 5,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        error: "Too many registration attempts. Please try again later."
    }
});

// --------------------------------------------------
// CUSTOMER REGISTRATION
// --------------------------------------------------

router.post("/register", customerRegisterLimiter, async (req, res) => {
    try {
        const name = String(req.body.name || "").trim();
        const email = String(req.body.email || "").trim().toLowerCase();
        const phone = String(req.body.phone || "").trim();
        const password = String(req.body.password || "");

        if (
            name.length < 2 ||
            name.length > 100 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            email.length > 254 ||
            password.length < 12 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            return res.status(400).json({
                error: "Enter a valid name and email address. Your password must be at least 12 characters and no more than 72 bytes."
            });
        }

        if (phone.length > 30) {
            return res.status(400).json({
                error: "Please enter a valid phone number."
            });
        }

        const customers = readCustomers();
        const lookup = emailLookup(email);

        if (customers.some(customer => customer.emailLookup === lookup)) {
            return res.status(409).json({
                error: "An account with this email already exists."
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const customer = {
            id: crypto.randomUUID(),
            emailLookup: lookup,
            encryptedName: encrypt(name),
            encryptedEmail: encrypt(email),
            encryptedPhone: encrypt(phone),
            encryptedAddresses: encrypt("[]"),
            passwordHash,
            createdAt: new Date().toISOString()
        };

        customers.push(customer);
        saveCustomers(customers);

        createCustomerSession(res, customer);

        res.status(201).json({
            success: true,
            message: "Your CATCHY account has been created.",
            customer: { id: customer.id, name, email, phone }
        });

    } catch (error) {
        console.error("Customer registration error:", error);

        res.status(500).json({
            error: "Unable to create your account. Please try again."
        });
    }
});

// --------------------------------------------------
// CUSTOMER LOGIN
// --------------------------------------------------

router.post("/login", customerLoginLimiter, async (req, res) => {
    try {
        const email = String(req.body.email || "").trim().toLowerCase();
        const password = String(req.body.password || "");

        if (!email || !password || email.length > 254) {
            return res.status(400).json({
                error: "Enter your email and password."
            });
        }

        const customers = readCustomers();
        const lookup = emailLookup(email);

        const customer = customers.find(
            item => item.emailLookup === lookup
        );

        if (
            !customer ||
            !(await bcrypt.compare(password, customer.passwordHash))
        ) {
            return res.status(401).json({
                error: "Incorrect email or password."
            });
        }

        createCustomerSession(res, customer);

        res.json({
            success: true,
            message: "You are signed in.",
            customer: {
                id: customer.id,
                name: decrypt(customer.encryptedName),
                email: decrypt(customer.encryptedEmail),
                phone: decrypt(customer.encryptedPhone)
            }
        });

    } catch (error) {
        console.error("Customer login error:", error);

        res.status(500).json({
            error: "Unable to sign in. Please try again."
        });
    }
});

// --------------------------------------------------
// CUSTOMER SESSION
// --------------------------------------------------

router.get("/session", (req, res) => {
    try {
        const session = getCustomerSession(req);

        if (!session) {
            return res.status(401).json({ authenticated: false });
        }

        const customer = readCustomers().find(
            item => item.id === session.customerId
        );

        if (!customer) {
            return res.status(401).json({ authenticated: false });
        }

        res.json({
            authenticated: true,
            customer: {
                id: customer.id,
                name: decrypt(customer.encryptedName),
                email: decrypt(customer.encryptedEmail),
                phone: decrypt(customer.encryptedPhone)
            }
        });

    } catch (error) {
        console.error("Customer session error:", error);

        res.status(500).json({
            error: "Unable to check your session."
        });
    }
});

// --------------------------------------------------
// CUSTOMER PROFILE
// --------------------------------------------------

router.get("/profile", requireCustomer, (req, res) => {
    try {
        const customer = readCustomers().find(
            item => item.id === req.customer.customerId
        );

        if (!customer) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        res.json({
            id: customer.id,
            name: decrypt(customer.encryptedName),
            email: decrypt(customer.encryptedEmail),
            phone: decrypt(customer.encryptedPhone),
            addresses: getCustomerAddresses(customer),
            createdAt: customer.createdAt
        });

    } catch (error) {
        console.error("Customer profile error:", error);

        res.status(500).json({
            error: "Unable to load your profile."
        });
    }
});

// --------------------------------------------------
// GET SAVED CUSTOMER ADDRESSES
// --------------------------------------------------

router.get("/addresses", requireCustomer, (req, res) => {
    try {
        const customer = readCustomers().find(
            item => item.id === req.customer.customerId
        );

        if (!customer) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        res.json({
            success: true,
            addresses: getCustomerAddresses(customer)
        });

    } catch (error) {
        console.error("Load customer addresses error:", error);

        res.status(500).json({
            error: "Unable to load your saved addresses."
        });
    }
});

// --------------------------------------------------
// ADD A CUSTOMER ADDRESS
// --------------------------------------------------

router.post("/addresses", requireCustomer, (req, res) => {
    try {
        const customers = readCustomers();

        const customer = customers.find(
            item => item.id === req.customer.customerId
        );

        if (!customer) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        const addresses = getCustomerAddresses(customer);

        if (addresses.length >= 20) {
            return res.status(400).json({
                error: "You can save a maximum of 20 addresses."
            });
        }

        const addressData = cleanAddressInput(req.body);

        const address = {
            id: crypto.randomUUID(),
            ...addressData,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        };

        addresses.push(address);

        saveCustomerAddresses(customer, addresses);
        saveCustomers(customers);

        res.status(201).json({
            success: true,
            message: "Your delivery address has been saved.",
            address
        });

    } catch (error) {
        console.error("Save customer address error:", error);

        res.status(400).json({
            error: error.message || "Unable to save your address."
        });
    }
});

// --------------------------------------------------
// EDIT A CUSTOMER ADDRESS
// --------------------------------------------------

router.put("/addresses/:addressId", requireCustomer, (req, res) => {
    try {
        const customers = readCustomers();

        const customer = customers.find(
            item => item.id === req.customer.customerId
        );

        if (!customer) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        const addresses = getCustomerAddresses(customer);

        const addressIndex = addresses.findIndex(
            item => item.id === req.params.addressId
        );

        if (addressIndex === -1) {
            return res.status(404).json({
                error: "Address not found."
            });
        }

        const addressData = cleanAddressInput(req.body);

        addresses[addressIndex] = {
            ...addresses[addressIndex],
            ...addressData,
            updatedAt: new Date().toISOString()
        };

        saveCustomerAddresses(customer, addresses);
        saveCustomers(customers);

        res.json({
            success: true,
            message: "Your delivery address has been updated.",
            address: addresses[addressIndex]
        });

    } catch (error) {
        console.error("Update customer address error:", error);

        res.status(400).json({
            error: error.message || "Unable to update your address."
        });
    }
});

// --------------------------------------------------
// DELETE A CUSTOMER ADDRESS
// --------------------------------------------------

router.delete("/addresses/:addressId", requireCustomer, (req, res) => {
    try {
        const customers = readCustomers();

        const customer = customers.find(
            item => item.id === req.customer.customerId
        );

        if (!customer) {
            return res.status(404).json({
                error: "Customer account not found."
            });
        }

        const addresses = getCustomerAddresses(customer);

        const addressIndex = addresses.findIndex(
            item => item.id === req.params.addressId
        );

        if (addressIndex === -1) {
            return res.status(404).json({
                error: "Address not found."
            });
        }

        addresses.splice(addressIndex, 1);

        saveCustomerAddresses(customer, addresses);
        saveCustomers(customers);

        res.json({
            success: true,
            message: "Your delivery address has been deleted."
        });

    } catch (error) {
        console.error("Delete customer address error:", error);

        res.status(500).json({
            error: "Unable to delete your address."
        });
    }
});

// --------------------------------------------------
// CUSTOMER LOGOUT
// --------------------------------------------------

router.post("/logout", (req, res) => {
    res.clearCookie(COOKIE_NAME, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        path: "/"
    });

    res.json({
        success: true,
        message: "You have been signed out."
    });
});

// --------------------------------------------------
// EXPORTED CUSTOMER AUTHENTICATION HELPERS
// --------------------------------------------------

router.requireCustomer = requireCustomer;

router.getCustomerId = (req) => {
    return req.customer?.customerId || null;
};

router.getCustomerSession = getCustomerSession;

module.exports = router;


require("dotenv").config();

const express = require("express");
const fs = require("fs");
const path = require("path");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const { rateLimit } = require("express-rate-limit");

const customerAuth = require("./customer-auth");
const createCustomerOrdersRouter = require("./customer-orders");
const createMonthlyTreatRouter = require("./monthly-treat");

const app = express();
const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, "data");
const UPLOAD_DIR = path.join(__dirname, "uploads");

const PRODUCTS_FILE = path.join(DATA_DIR, "products.json");
const ORDERS_FILE = path.join(DATA_DIR, "orders.json");
const DRIVERS_FILE = path.join(DATA_DIR, "drivers.json");

const ADMIN_COOKIE = "catchy_admin_session";
const DRIVER_COOKIE = "catchy_driver_session";

const ADMIN_SESSION_DURATION = 8 * 60 * 60 * 1000;
const DRIVER_SESSION_DURATION = 12 * 60 * 60 * 1000;

// --------------------------------------------------
// FOLDERS AND DATA
// --------------------------------------------------

for (const folder of [DATA_DIR, UPLOAD_DIR]) {
    if (!fs.existsSync(folder)) {
        fs.mkdirSync(folder, { recursive: true });
    }
}

function readData(file) {
    try {
        const data = JSON.parse(fs.readFileSync(file, "utf8"));
        return Array.isArray(data) ? data : [];
    } catch (error) {
        console.error(
            "Could not read data file:",
            path.basename(file),
            error.message
        );

        return [];
    }
}

function saveData(file, data) {
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

function deleteUploadedImage(image) {
    if (!image || !image.startsWith("/uploads/")) return;

    const filename = path.basename(image);
    const imagePath = path.join(UPLOAD_DIR, filename);

    if (fs.existsSync(imagePath)) {
        fs.unlinkSync(imagePath);
    }
}

for (const file of [PRODUCTS_FILE, ORDERS_FILE, DRIVERS_FILE]) {
    if (!fs.existsSync(file)) {
        saveData(file, []);
    }
}

// --------------------------------------------------
// IMAGE UPLOAD
// --------------------------------------------------

const storage = multer.diskStorage({
    destination: (req, file, callback) => {
        callback(null, UPLOAD_DIR);
    },

    filename: (req, file, callback) => {
        const extension = path.extname(file.originalname).toLowerCase();

        callback(
            null,
            Date.now() + "-" + Math.round(Math.random() * 1e9) + extension
        );
    }
});

const upload = multer({
    storage,

    limits: {
        fileSize: 5 * 1024 * 1024
    },

    fileFilter: (req, file, callback) => {
        const allowed = [
            "image/jpeg",
            "image/png",
            "image/webp",
            "image/gif"
        ];

        if (!allowed.includes(file.mimetype)) {
            return callback(
                new Error("Only JPG, PNG, WEBP and GIF images are allowed.")
            );
        }

        callback(null, true);
    }
});

// --------------------------------------------------
// GENERAL MIDDLEWARE
// --------------------------------------------------

app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

// --------------------------------------------------
// CUSTOMER: SECURE LIVE ORDER TRACKING
// --------------------------------------------------

app.get(
    "/api/customer/orders/:id/tracking",
    customerAuth.requireCustomer,
    (req, res) => {
        try {
            const customerId = customerAuth.getCustomerId(req);
            const orders = readData(ORDERS_FILE);

            const order = orders.find(item =>
                (
                    String(item.id) === String(req.params.id) ||
                    String(item.orderNumber) === String(req.params.id)
                ) &&
                String(item.customerId || "") === String(customerId || "")
            );

            if (!order) {
                return res.status(404).json({
                    error: "Order not found in your account."
                });
            }

            res.json({
                success: true,

                order: {
                    id: order.id,
                    status: order.status,
                    total: order.total,
                    deliveryType: order.deliveryType,
                    createdAt: order.createdAt,
                    driverName: order.driverName || null,

                    tracking: order.tracking || {
                        status: "Awaiting driver",
                        latitude: null,
                        longitude: null,
                        updatedAt: null
                    }
                }
            });

        } catch (error) {
            console.error("Customer tracking error:", error);

            res.status(500).json({
                error: "Unable to retrieve tracking information."
            });
        }
    }
);

// --------------------------------------------------
// CUSTOMER AUTHENTICATION AND ORDER ROUTES
// --------------------------------------------------

app.use(
    "/api/customer/orders",
    createCustomerOrdersRouter({
        ordersFile: ORDERS_FILE,
        requireCustomer: customerAuth.requireCustomer,
        getCustomerId: customerAuth.getCustomerId
    })
);

// --------------------------------------------------
// CUSTOMER: CATCHY MONTHLY TREAT
// --------------------------------------------------

app.use(
    "/api/customer/monthly-treat",
    createMonthlyTreatRouter({
        ordersFile: ORDERS_FILE,
        settingsFile: path.join(DATA_DIR, "monthly-treat.json"),
        requireCustomer: customerAuth.requireCustomer,
        getCustomerId: customerAuth.getCustomerId
    })
);

// Customer registration, login, logout and account routes.
app.use("/api/customer", customerAuth);

// --------------------------------------------------
// ADMIN AUTHENTICATION
// --------------------------------------------------

function getAdminSession(req) {
    const token = req.cookies[ADMIN_COOKIE];

    if (!token || !process.env.JWT_SECRET) return null;

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        return decoded.role === "admin" ? decoded : null;

    } catch {
        return null;
    }
}

function requireAdmin(req, res, next) {
    const admin = getAdminSession(req);

    if (!admin) {
        return res.status(401).json({
            error: "Please sign in to access the admin dashboard."
        });
    }

    req.admin = admin;
    next();
}

function requireAdminPage(req, res, next) {
    const admin = getAdminSession(req);

    if (!admin) {
        return res.redirect("/admin-login.html");
    }

    req.admin = admin;
    next();
}

const adminLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-8",
    legacyHeaders: false,

    message: {
        error: "Too many login attempts. Please try again in 15 minutes."
    }
});

// Admin login
app.post("/api/admin/login", adminLoginLimiter, async (req, res) => {
    try {
        const email = String(req.body.email || "").trim().toLowerCase();
        const password = String(req.body.password || "");

        if (
            !process.env.ADMIN_EMAIL ||
            !process.env.ADMIN_PASSWORD_HASH ||
            !process.env.JWT_SECRET
        ) {
            return res.status(503).json({
                error: "Admin login is not configured correctly."
            });
        }

        const correctEmail =
            email === process.env.ADMIN_EMAIL.trim().toLowerCase();

        const correctPassword = await bcrypt.compare(
            password,
            process.env.ADMIN_PASSWORD_HASH
        );

        if (!correctEmail || !correctPassword) {
            return res.status(401).json({
                error: "Incorrect email or password."
            });
        }

        const token = jwt.sign(
            {
                role: "admin",
                email: process.env.ADMIN_EMAIL
            },
            process.env.JWT_SECRET,
            { expiresIn: "8h" }
        );

        res.cookie(ADMIN_COOKIE, token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            maxAge: ADMIN_SESSION_DURATION,
            path: "/"
        });

        res.json({
            success: true,
            message: "Admin login successful."
        });

    } catch (error) {
        console.error("Admin login error:", error);

        res.status(500).json({
            error: "Unable to sign in. Please try again."
        });
    }
});

// Admin session
app.get("/api/admin/session", (req, res) => {
    const admin = getAdminSession(req);

    if (!admin) {
        return res.status(401).json({
            authenticated: false
        });
    }

    res.json({
        authenticated: true,
        email: admin.email
    });
});

// Admin logout
app.post("/api/admin/logout", (req, res) => {
    res.clearCookie(ADMIN_COOKIE, {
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

// Protect admin API routes registered after this point.
// Login, session and logout remain accessible above.
app.use("/api/admin", requireAdmin);
// CATCHY – THE MONTHLY TREAT ADMIN
app.use(
    "/api/admin/monthly-treat",
    createMonthlyTreatRouter.createAdminRouter({
        ordersFile: ORDERS_FILE,
        settingsFile: path.join(DATA_DIR, "monthly-treat.json")
    })
);
// --------------------------------------------------
// DRIVER AUTHENTICATION
// --------------------------------------------------

function getDriverSession(req) {
    const token = req.cookies[DRIVER_COOKIE];

    if (!token || !process.env.JWT_SECRET) return null;

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        if (decoded.role !== "driver" || !decoded.driverId) {
            return null;
        }

        const drivers = readData(DRIVERS_FILE);

        const driver = drivers.find(
            item => item.id === decoded.driverId && item.active !== false
        );

        if (!driver) return null;

        return {
            driverId: driver.id,
            name: driver.name,
            email: driver.email
        };

    } catch {
        return null;
    }
}

function requireDriver(req, res, next) {
    const driver = getDriverSession(req);

    if (!driver) {
        return res.status(401).json({
            error: "Please sign in with your driver account."
        });
    }

    req.driver = driver;
    next();
}

const driverLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 8,
    standardHeaders: "draft-8",
    legacyHeaders: false,

    message: {
        error: "Too many driver login attempts. Please try again later."
    }
});

// Driver login
app.post("/api/driver/login", driverLoginLimiter, async (req, res) => {
    try {
        const email = String(req.body.email || "").trim().toLowerCase();
        const password = String(req.body.password || "");

        if (!email || !password) {
            return res.status(400).json({
                error: "Enter your email and password."
            });
        }

        const drivers = readData(DRIVERS_FILE);

        const driver = drivers.find(
            item => item.email === email && item.active !== false
        );

        if (!driver) {
            return res.status(401).json({
                error: "Incorrect email or password."
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            driver.passwordHash
        );

        if (!validPassword) {
            return res.status(401).json({
                error: "Incorrect email or password."
            });
        }

        if (!process.env.JWT_SECRET) {
            return res.status(503).json({
                error: "Server authentication is not configured."
            });
        }

        const token = jwt.sign(
            {
                role: "driver",
                driverId: driver.id
            },
            process.env.JWT_SECRET,
            { expiresIn: "12h" }
        );

        res.cookie(DRIVER_COOKIE, token, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            maxAge: DRIVER_SESSION_DURATION,
            path: "/"
        });

        res.json({
            success: true,

            driver: {
                id: driver.id,
                name: driver.name,
                email: driver.email
            }
        });

    } catch (error) {
        console.error("Driver login error:", error);

        res.status(500).json({
            error: "Unable to sign in."
        });
    }
});

// Driver session
app.get("/api/driver/session", requireDriver, (req, res) => {
    res.json({
        authenticated: true,
        driver: req.driver
    });
});

// Driver logout
app.post("/api/driver/logout", (req, res) => {
    res.clearCookie(DRIVER_COOKIE, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        path: "/"
    });

    res.json({
        success: true
    });
});

// --------------------------------------------------
// ADMIN: DRIVER MANAGEMENT
// --------------------------------------------------

// View drivers without exposing password hashes.
app.get("/api/admin/drivers", (req, res) => {
    const drivers = readData(DRIVERS_FILE).map(driver => ({
        id: driver.id,
        name: driver.name,
        email: driver.email,
        active: driver.active !== false,
        createdAt: driver.createdAt
    }));

    res.json(drivers);
});

// Create a driver account.
app.post("/api/admin/drivers", async (req, res) => {
    try {
        const name = String(req.body.name || "").trim();
        const email = String(req.body.email || "").trim().toLowerCase();
        const password = String(req.body.password || "");

        if (name.length < 2 || name.length > 100) {
            return res.status(400).json({
                error: "Enter a driver name between 2 and 100 characters."
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({
                error: "Enter a valid driver email address."
            });
        }

        if (
            password.length < 12 ||
            Buffer.byteLength(password, "utf8") > 72
        ) {
            return res.status(400).json({
                error: "Driver passwords must be at least 12 characters and no more than 72 bytes."
            });
        }

        const drivers = readData(DRIVERS_FILE);

        if (drivers.some(driver => driver.email === email)) {
            return res.status(409).json({
                error: "A driver account with this email already exists."
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const driver = {
            id: "DRV-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8),
            name,
            email,
            passwordHash,
            active: true,
            createdAt: new Date().toISOString()
        };

        drivers.push(driver);
        saveData(DRIVERS_FILE, drivers);

        res.status(201).json({
            success: true,

            driver: {
                id: driver.id,
                name: driver.name,
                email: driver.email,
                active: true
            }
        });

    } catch (error) {
        console.error("Create driver error:", error);

        res.status(500).json({
            error: "Unable to create driver account."
        });
    }
});

// Activate or deactivate a driver.
app.put("/api/admin/drivers/:id", (req, res) => {
    const drivers = readData(DRIVERS_FILE);

    const driver = drivers.find(item => item.id === req.params.id);

    if (!driver) {
        return res.status(404).json({
            error: "Driver not found."
        });
    }

    if (typeof req.body.active !== "boolean") {
        return res.status(400).json({
            error: "Choose whether the driver account should be active."
        });
    }

    driver.active = req.body.active;
    saveData(DRIVERS_FILE, drivers);

    res.json({
        success: true,
        active: driver.active
    });
});

// --------------------------------------------------
// ADMIN PAGES
// --------------------------------------------------

app.get("/admin-login.html", (req, res) => {
    res.sendFile(path.join(__dirname, "admin-login.html"));
});

app.get("/admin", (req, res) => {
    if (!getAdminSession(req)) {
        return res.redirect("/admin-login.html");
    }

    res.redirect("/admin.html");
});

app.get("/admin.html", requireAdminPage, (req, res) => {
    res.sendFile(path.join(__dirname, "admin.html"));
});

app.get("/admin-drivers.html", requireAdminPage, (req, res) => {
    res.sendFile(path.join(__dirname, "admin-drivers.html"));
});

// --------------------------------------------------
// PRIVATE FILE PROTECTION
// --------------------------------------------------

app.use("/data", (req, res) => {
    res.status(404).send("Not found.");
});

app.use((req, res, next) => {
    const blockedFiles = [
        "/server.js",
        "/customer-auth.js",
        "/customer-orders.js",
        "/monthly-treat.js",
        "/setup-admin.js",
        "/package.json",
        "/package-lock.json",
        "/.env"
    ];

    if (
        blockedFiles.includes(req.path) ||
        req.path.startsWith("/CATCHY-BACKUP/")
    ) {
        return res.status(404).send("Not found.");
    }

    next();
});

app.use("/uploads", express.static(UPLOAD_DIR));
app.use(express.static(__dirname));

// --------------------------------------------------
// CUSTOMER: AVAILABLE PRODUCTS
// --------------------------------------------------

app.get("/api/products", (req, res) => {
    const products = readData(PRODUCTS_FILE);

    res.json(
        products.filter(product => product.available !== false)
    );
});

// --------------------------------------------------
// ADMIN: PRODUCTS
// --------------------------------------------------

app.get("/api/admin/products", (req, res) => {
    res.json(readData(PRODUCTS_FILE));
});

app.post("/api/admin/products", (req, res, next) => {
    upload.single("image")(req, res, error => {
        if (error) return next(error);

        const products = readData(PRODUCTS_FILE);
        const { name, price, category, description } = req.body;

        if (
            !name ||
            price === undefined ||
            price === "" ||
            !Number.isFinite(Number(price)) ||
            Number(price) < 0 ||
            !category
        ) {
            if (req.file) {
                deleteUploadedImage("/uploads/" + req.file.filename);
            }

            return res.status(400).json({
                error: "Enter a name, valid price and category."
            });
        }

        const product = {
            id: Date.now().toString(),
            name: String(name).trim(),
            price: Number(price),
            category: String(category).trim(),
            description: String(description || ""),
            image: req.file ? "/uploads/" + req.file.filename : "",
            available: true
        };

        products.push(product);
        saveData(PRODUCTS_FILE, products);

        res.json({
            success: true,
            product
        });
    });
});

app.put("/api/admin/products/:id", (req, res, next) => {
    upload.single("image")(req, res, error => {
        if (error) return next(error);

        const products = readData(PRODUCTS_FILE);

        const index = products.findIndex(
            product => product.id === req.params.id
        );

        if (index === -1) {
            if (req.file) {
                deleteUploadedImage("/uploads/" + req.file.filename);
            }

            return res.status(404).json({
                error: "Product not found."
            });
        }

        const oldImage = products[index].image;

        const updatedProduct = {
            ...products[index],
            ...req.body,
            id: products[index].id
        };

        if (req.file) {
            updatedProduct.image = "/uploads/" + req.file.filename;
        }

        if (req.body.image === "") {
            updatedProduct.image = "";
        }

        updatedProduct.price = Number(updatedProduct.price);

        if (
            !Number.isFinite(updatedProduct.price) ||
            updatedProduct.price < 0
        ) {
            if (req.file) {
                deleteUploadedImage("/uploads/" + req.file.filename);
            }

            return res.status(400).json({
                error: "Enter a valid product price."
            });
        }

        if (oldImage && oldImage !== updatedProduct.image) {
            deleteUploadedImage(oldImage);
        }

        products[index] = updatedProduct;
        saveData(PRODUCTS_FILE, products);

        res.json({
            success: true,
            product: updatedProduct
        });
    });
});

app.delete("/api/admin/products/:id", (req, res) => {
    const products = readData(PRODUCTS_FILE);

    const product = products.find(
        item => item.id === req.params.id
    );

    if (!product) {
        return res.status(404).json({
            error: "Product not found."
        });
    }

    deleteUploadedImage(product.image);

    saveData(
        PRODUCTS_FILE,
        products.filter(item => item.id !== req.params.id)
    );

    res.json({
        success: true
    });
});

// --------------------------------------------------
// CUSTOMER: PLACE AN ORDER
// --------------------------------------------------

app.post("/api/orders", (req, res) => {
    const {
        customer,
        phone,
        address,
        items,
        deliveryType: requestedDeliveryType
    } = req.body;

    if (
        !customer ||
        !phone ||
        !Array.isArray(items) ||
        items.length === 0
    ) {
        return res.status(400).json({
            error: "Complete your order details."
        });
    }

    const requestedType = String(requestedDeliveryType || "")
        .trim()
        .toLowerCase();

    const legacyCollection =
        !requestedType &&
        String(address || "").trim().toLowerCase() === "collection";

    if (
        requestedType &&
        requestedType !== "delivery" &&
        requestedType !== "collection"
    ) {
        return res.status(400).json({
            error: "Choose Delivery or Collection."
        });
    }

    const deliveryType =
        requestedType === "collection" || legacyCollection
            ? "Collection"
            : "Delivery";

    const cleanAddress =
        deliveryType === "Collection"
            ? ""
            : String(address || "").trim();

    if (deliveryType === "Delivery" && !cleanAddress) {
        return res.status(400).json({
            error: "Please enter your delivery address."
        });
    }

    const products = readData(PRODUCTS_FILE);

    let total = 0;
    const orderItems = [];

    for (const item of items) {
        const itemId = item.id || item.productId;

        const product = products.find(
            p => String(p.id) === String(itemId) && p.available !== false
        );

        const quantity = Number(item.quantity);

        if (
            !product ||
            !Number.isInteger(quantity) ||
            quantity < 1 ||
            quantity > 100
        ) {
            return res.status(400).json({
                error: "An item is unavailable or has an invalid quantity."
            });
        }

        total += product.price * quantity;

        orderItems.push({
            productId: product.id,
            id: product.id,
            name: product.name,
            price: product.price,
            quantity
        });
    }

    const customerSession = customerAuth.getCustomerSession(req);
    const orders = readData(ORDERS_FILE);

    const order = {
        id: "CAT-" + Date.now(),

        customerId: customerSession
            ? customerSession.customerId
            : null,

        customer: String(customer).trim(),
        phone: String(phone).trim(),

        deliveryType,
        address: cleanAddress,

        items: orderItems,
        total,

        status: "Pending",

        // Orders remain unpaid until a verified payment
        // provider notification confirms the transaction.
        paymentStatus: "Unpaid",
        paymentProvider: null,
        paymentReference: null,
        paidAt: null,

        driverId: null,
        driverName: null,

        tracking: {
            status: deliveryType === "Delivery"
                ? "Awaiting driver"
                : "Not required",

            latitude: null,
            longitude: null,
            updatedAt: null
        },

        createdAt: new Date().toISOString()
    };

    orders.unshift(order);
    saveData(ORDERS_FILE, orders);

    res.json({
        success: true,
        order
    });
});

// --------------------------------------------------
// ADMIN: VIEW AND UPDATE ORDERS
// --------------------------------------------------

app.get("/api/admin/orders", (req, res) => {
    res.json(readData(ORDERS_FILE));
});

app.put("/api/admin/orders/:id", (req, res) => {
    const orders = readData(ORDERS_FILE);

    const order = orders.find(item => item.id === req.params.id);

    if (!order) {
        return res.status(404).json({
            error: "Order not found."
        });
    }

    const allowed = [
        "Pending",
        "Confirmed",
        "Preparing",
        "Ready",
        "On the way",
        "Arriving",
        "Picked up",
        "Completed",
        "Cancelled"
    ];

    if (!allowed.includes(req.body.status)) {
        return res.status(400).json({
            error: "Invalid order status."
        });
    }

    order.status = req.body.status;

    if (!order.tracking) {
        order.tracking = {};
    }

    order.tracking.status = req.body.status;

    // Changing an order's status does not change its payment status.
    saveData(ORDERS_FILE, orders);

    res.json({
        success: true
    });
});

// --------------------------------------------------
// ADMIN: ASSIGN DELIVERY TO A DRIVER
// --------------------------------------------------

app.put("/api/admin/orders/:id/assign-driver", (req, res) => {
    const driverId = String(req.body.driverId || "").trim();

    if (!driverId) {
        return res.status(400).json({
            error: "Select a driver."
        });
    }

    const drivers = readData(DRIVERS_FILE);

    const driver = drivers.find(
        item => item.id === driverId && item.active !== false
    );

    if (!driver) {
        return res.status(404).json({
            error: "Active driver not found."
        });
    }

    const orders = readData(ORDERS_FILE);

    const order = orders.find(item => item.id === req.params.id);

    if (!order) {
        return res.status(404).json({
            error: "Order not found."
        });
    }

    if (order.deliveryType !== "Delivery") {
        return res.status(400).json({
            error: "Drivers can only be assigned to delivery orders."
        });
    }

    if (["Completed", "Cancelled"].includes(order.status)) {
        return res.status(400).json({
            error: "This order is already closed."
        });
    }

    order.driverId = driver.id;
    order.driverName = driver.name;

    if (!order.tracking) {
        order.tracking = {};
    }

    order.tracking.status = "Driver assigned";
    order.tracking.latitude = null;
    order.tracking.longitude = null;
    order.tracking.updatedAt = null;

    order.status = "Confirmed";

    saveData(ORDERS_FILE, orders);

    res.json({
        success: true,
        message: "Driver assigned successfully.",

        order: {
            id: order.id,
            driverId: order.driverId,
            driverName: order.driverName,
            status: order.status
        }
    });
});

// --------------------------------------------------
// DRIVER: VIEW ASSIGNED ORDERS
// --------------------------------------------------

app.get("/api/driver/orders", requireDriver, (req, res) => {
    const orders = readData(ORDERS_FILE);

    const assignedOrders = orders
        .filter(order =>
            order.driverId === req.driver.driverId &&
            order.deliveryType === "Delivery" &&
            !["Completed", "Cancelled"].includes(order.status)
        )
        .map(order => ({
            id: order.id,
            customer: order.customer,
            phone: order.phone,
            address: order.address,
            items: order.items,
            total: order.total,
            status: order.status,
            deliveryType: order.deliveryType,
            tracking: order.tracking,
            createdAt: order.createdAt
        }));

    res.json({
        orders: assignedOrders
    });
});

// --------------------------------------------------
// DRIVER: UPDATE OWN ASSIGNED DELIVERY GPS
// --------------------------------------------------

app.post("/api/driver/update-location", requireDriver, (req, res) => {
    const orderId = String(req.body.orderId || "").trim();

    const latitude = Number(req.body.latitude ?? req.body.lat);
    const longitude = Number(req.body.longitude ?? req.body.lng);

    if (
        !orderId ||
        !Number.isFinite(latitude) ||
        !Number.isFinite(longitude) ||
        latitude < -90 ||
        latitude > 90 ||
        longitude < -180 ||
        longitude > 180
    ) {
        return res.status(400).json({
            error: "A valid order ID and GPS location are required."
        });
    }

    const orders = readData(ORDERS_FILE);

    const order = orders.find(item => item.id === orderId);

    if (!order) {
        return res.status(404).json({
            error: "Order not found."
        });
    }

    if (order.driverId !== req.driver.driverId) {
        return res.status(403).json({
            error: "You are not assigned to this delivery."
        });
    }

    if (
        order.deliveryType !== "Delivery" ||
        ["Completed", "Cancelled"].includes(order.status)
    ) {
        return res.status(400).json({
            error: "This delivery cannot receive GPS updates."
        });
    }

    const requestedStatus = String(req.body.status || "").trim();

    const allowedDriverStatuses = [
        "On the way",
        "Arriving",
        "Completed"
    ];

    if (
        requestedStatus &&
        !allowedDriverStatuses.includes(requestedStatus)
    ) {
        return res.status(400).json({
            error: "Invalid delivery status."
        });
    }

    if (!order.tracking) {
        order.tracking = {};
    }

    order.tracking.latitude = latitude;
    order.tracking.longitude = longitude;
    order.tracking.updatedAt = new Date().toISOString();
    order.tracking.status = requestedStatus || "On the way";

    order.status = requestedStatus || "On the way";

    // GPS and delivery completion do not verify payment.
    saveData(ORDERS_FILE, orders);

    res.json({
        success: true,
        status: order.status,
        updatedAt: order.tracking.updatedAt
    });
});

// --------------------------------------------------
// PUBLIC TRACKING ENDPOINTS REMOVED
// --------------------------------------------------

// The old public endpoints /api/track/:id and
// /api/orders/:id/tracking are intentionally not registered.
// Customer tracking uses the authenticated customer account API.

// --------------------------------------------------
// ERROR HANDLING
// --------------------------------------------------

app.use((err, req, res, next) => {
    console.error("Server error:", err.message);

    if (
        err instanceof multer.MulterError &&
        err.code === "LIMIT_FILE_SIZE"
    ) {
        return res.status(400).json({
            error: "Image is too large. Maximum size is 5MB."
        });
    }

    res.status(400).json({
        error: err.message || "Something went wrong."
    });
});

// --------------------------------------------------
// HOME PAGE
// --------------------------------------------------

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, () => {
    console.log("CATCHY WEBSITE IS RUNNING");
    console.log(`Open http://localhost:${PORT}`);
});

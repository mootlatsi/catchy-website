
const express = require("express");
const fs = require("fs");
const path = require("path");

function createMonthlyTreatRouter(options = {}) {
    const router = express.Router();

    const ordersFile = options.ordersFile ||
        path.join(__dirname, "data", "orders.json");

    const settingsFile = options.settingsFile ||
        path.join(__dirname, "data", "monthly-treat.json");

    const requireCustomer = options.requireCustomer;
    const getCustomerId = options.getCustomerId;

    if (typeof requireCustomer !== "function") {
        throw new Error("Customer authentication middleware is required.");
    }

    if (typeof getCustomerId !== "function") {
        throw new Error("Customer ID resolver is required.");
    }

    const DEFAULT_SETTINGS = {
        enabled: false,
        minimumSpend: 0,
        prizeValueCap: 0
    };

    function readJsonFile(file, fallback) {
        try {
            if (!fs.existsSync(file)) return fallback;

            const contents = fs.readFileSync(file, "utf8");

            if (!contents.trim()) return fallback;

            return JSON.parse(contents);
        } catch (error) {
            console.error("Monthly Treat file error:", error);
            return fallback;
        }
    }

    function writeSettings(settings) {
        const directory = path.dirname(settingsFile);

        if (!fs.existsSync(directory)) {
            fs.mkdirSync(directory, { recursive: true });
        }

        const temporaryFile = settingsFile + ".tmp";

        fs.writeFileSync(
            temporaryFile,
            JSON.stringify(settings, null, 4),
            "utf8"
        );

        fs.renameSync(temporaryFile, settingsFile);
    }

    function readOrders() {
        const data = readJsonFile(ordersFile, []);

        if (Array.isArray(data)) return data;

        if (data && Array.isArray(data.orders)) {
            return data.orders;
        }

        return [];
    }

    function readSettings() {
        const saved = readJsonFile(settingsFile, {});

        return {
            enabled: saved.enabled === true,
            minimumSpend: Number(saved.minimumSpend) || 0,
            prizeValueCap: Number(saved.prizeValueCap) || 0
        };
    }

    function getSouthAfricanMonth(dateValue) {
        const date = new Date(dateValue);

        if (Number.isNaN(date.getTime())) return null;

        const parts = new Intl.DateTimeFormat("en-ZA", {
            timeZone: "Africa/Johannesburg",
            year: "numeric",
            month: "2-digit"
        }).formatToParts(date);

        const year = parts.find(part =>
            part.type === "year"
        )?.value;

        const month = parts.find(part =>
            part.type === "month"
        )?.value;

        return year && month ? `${year}-${month}` : null;
    }

    function getCurrentMonth() {
        return getSouthAfricanMonth(new Date());
    }

    function getOrderCustomerId(order) {
        return order.customerId ||
            order.customer?.id ||
            order.userId ||
            null;
    }

    function belongsToCustomer(order, customerId) {
        const linkedId = getOrderCustomerId(order);

        return linkedId != null &&
            String(linkedId) === String(customerId);
    }

    function isQualifyingOrder(order, currentMonth) {
        const status = String(order.status || "")
            .trim()
            .toLowerCase();

        const paymentStatus = String(order.paymentStatus || "")
            .trim()
            .toLowerCase();

        const orderMonth = getSouthAfricanMonth(
            order.createdAt || order.date
        );

        const total = Number(order.total);

        return (
            status === "completed" &&
            paymentStatus === "paid" &&
            orderMonth === currentMonth &&
            Number.isFinite(total) &&
            total > 0
        );
    }

    function calculateSpending(orders, currentMonth) {
        const spending = new Map();

        for (const order of orders) {
            if (!isQualifyingOrder(order, currentMonth)) continue;

            const customerId = getOrderCustomerId(order);

            if (customerId == null) continue;

            const key = String(customerId);

            const current = spending.get(key) || {
                total: 0,
                orderCount: 0
            };

            current.total += Number(order.total);
            current.orderCount += 1;

            spending.set(key, current);
        }

        return spending;
    }

    // CUSTOMER: View personal Monthly Treat progress.

    router.get("/status", requireCustomer, (req, res) => {
        try {
            const customerId = getCustomerId(req);

            if (!customerId) {
                return res.status(401).json({
                    error: "Customer account could not be identified."
                });
            }

            const settings = readSettings();
            const currentMonth = getCurrentMonth();

            const spending = calculateSpending(
                readOrders(),
                currentMonth
            );

            const customerSpending = spending.get(
                String(customerId)
            ) || {
                total: 0,
                orderCount: 0
            };

            const minimumSpend = settings.minimumSpend;

            const highestSpend = Math.max(
                0,
                ...Array.from(spending.values()).map(item => item.total)
            );

            const currentlyLeading =
                settings.enabled &&
                customerSpending.total > 0 &&
                customerSpending.total === highestSpend;

            const eligible =
                settings.enabled &&
                minimumSpend > 0 &&
                customerSpending.total >= minimumSpend;

            return res.json({
                promotion: {
                    name: "CATCHY – THE MONTHLY TREAT",
                    active: settings.enabled,
                    month: currentMonth
                },

                customer: {
                    monthlySpend: Number(
                        customerSpending.total.toFixed(2)
                    ),
                    qualifyingOrders: customerSpending.orderCount,
                    minimumSpend,
                    amountRemaining: Math.max(
                        0,
                        Number(
                            (minimumSpend - customerSpending.total).toFixed(2)
                        )
                    ),
                    eligible,
                    currentlyLeading
                },

                message: !settings.enabled
                    ? "The Monthly Treat promotion is not active yet."
                    : eligible
                        ? "You have reached the spending requirement. Keep enjoying CATCHY!"
                        : "Keep ordering from CATCHY to reach the Monthly Treat spending requirement."
            });

        } catch (error) {
            console.error("Monthly Treat status error:", error);

            return res.status(500).json({
                error: "Unable to load your Monthly Treat status."
            });
        }
    });

    return router;
}


// ADMIN: Separate router.
// Mount this under /api/admin/monthly-treat AFTER the
// server's global /api/admin authentication middleware.

function createMonthlyTreatAdminRouter(options = {}) {
    const router = express.Router();

    const ordersFile = options.ordersFile ||
        path.join(__dirname, "data", "orders.json");

    const settingsFile = options.settingsFile ||
        path.join(__dirname, "data", "monthly-treat.json");

    const DEFAULT_SETTINGS = {
        enabled: false,
        minimumSpend: 0,
        prizeValueCap: 0
    };

    function readJsonFile(file, fallback) {
        try {
            if (!fs.existsSync(file)) return fallback;

            const contents = fs.readFileSync(file, "utf8");

            if (!contents.trim()) return fallback;

            return JSON.parse(contents);
        } catch (error) {
            console.error("Monthly Treat admin file error:", error);
            return fallback;
        }
    }

    function readSettings() {
        const saved = readJsonFile(settingsFile, {});

        return {
            enabled: saved.enabled === true,
            minimumSpend: Number(saved.minimumSpend) || 0,
            prizeValueCap: Number(saved.prizeValueCap) || 0
        };
    }

    function writeSettings(settings) {
        const directory = path.dirname(settingsFile);

        if (!fs.existsSync(directory)) {
            fs.mkdirSync(directory, { recursive: true });
        }

        const temporaryFile = settingsFile + ".tmp";

        fs.writeFileSync(
            temporaryFile,
            JSON.stringify(settings, null, 4),
            "utf8"
        );

        fs.renameSync(temporaryFile, settingsFile);
    }

    function readOrders() {
        const data = readJsonFile(ordersFile, []);

        if (Array.isArray(data)) return data;

        if (data && Array.isArray(data.orders)) {
            return data.orders;
        }

        return [];
    }

    function getSouthAfricanMonth(dateValue) {
        const date = new Date(dateValue);

        if (Number.isNaN(date.getTime())) return null;

        const parts = new Intl.DateTimeFormat("en-ZA", {
            timeZone: "Africa/Johannesburg",
            year: "numeric",
            month: "2-digit"
        }).formatToParts(date);

        const year = parts.find(part =>
            part.type === "year"
        )?.value;

        const month = parts.find(part =>
            part.type === "month"
        )?.value;

        return year && month ? `${year}-${month}` : null;
    }

    function getOrderCustomerId(order) {
        return order.customerId ||
            order.customer?.id ||
            order.userId ||
            null;
    }

    function calculateLeaderboard() {
        const currentMonth = getSouthAfricanMonth(new Date());
        const spending = new Map();

        for (const order of readOrders()) {
            const status = String(order.status || "")
                .trim()
                .toLowerCase();

            const paymentStatus = String(order.paymentStatus || "")
                .trim()
                .toLowerCase();

            const orderMonth = getSouthAfricanMonth(
                order.createdAt || order.date
            );

            const total = Number(order.total);
            const customerId = getOrderCustomerId(order);

            if (
                status !== "completed" ||
                paymentStatus !== "paid" ||
                orderMonth !== currentMonth ||
                !Number.isFinite(total) ||
                total <= 0 ||
                customerId == null
            ) {
                continue;
            }

            const key = String(customerId);

            const current = spending.get(key) || {
                customerId: key,
                monthlySpend: 0,
                qualifyingOrders: 0
            };

            current.monthlySpend += total;
            current.qualifyingOrders += 1;

            spending.set(key, current);
        }

        return Array.from(spending.values())
            .map(customer => ({
                ...customer,
                monthlySpend: Number(customer.monthlySpend.toFixed(2))
            }))
            .sort((a, b) =>
                b.monthlySpend - a.monthlySpend
            );
    }

    // GET: Current promotion settings.

    router.get("/", (req, res) => {
        try {
            return res.json({
                promotion: {
                    name: "CATCHY – THE MONTHLY TREAT",
                    month: getSouthAfricanMonth(new Date())
                },
                settings: readSettings()
            });
        } catch (error) {
            console.error("Monthly Treat settings error:", error);

            return res.status(500).json({
                error: "Unable to load Monthly Treat settings."
            });
        }
    });

    // PUT: Save promotion settings.

    router.put("/", (req, res) => {
        try {
            const enabled = req.body.enabled;
            const minimumSpend = Number(req.body.minimumSpend);
            const prizeValueCap = Number(req.body.prizeValueCap);

            if (typeof enabled !== "boolean") {
                return res.status(400).json({
                    error: "Promotion enabled status must be true or false."
                });
            }

            if (
                !Number.isFinite(minimumSpend) ||
                minimumSpend < 0 ||
                minimumSpend > 10000000
            ) {
                return res.status(400).json({
                    error: "Enter a valid minimum spending amount."
                });
            }

            if (
                !Number.isFinite(prizeValueCap) ||
                prizeValueCap < 0 ||
                prizeValueCap > 10000000
            ) {
                return res.status(400).json({
                    error: "Enter a valid maximum prize value."
                });
            }

            if (
                enabled &&
                (minimumSpend <= 0 || prizeValueCap <= 0)
            ) {
                return res.status(400).json({
                    error: "Set both the minimum spend and prize value before activating the promotion."
                });
            }

            const settings = {
                enabled,
                minimumSpend: Number(minimumSpend.toFixed(2)),
                prizeValueCap: Number(prizeValueCap.toFixed(2))
            };

            writeSettings(settings);

            return res.json({
                success: true,
                message: "Monthly Treat settings saved successfully.",
                settings
            });

        } catch (error) {
            console.error("Monthly Treat settings save error:", error);

            return res.status(500).json({
                error: "Unable to save Monthly Treat settings."
            });
        }
    });

    // GET: Current month's qualifying spending leaderboard.

    router.get("/leaderboard", (req, res) => {
        try {
            const leaderboard = calculateLeaderboard();
            const settings = readSettings();

            return res.json({
                promotion: "CATCHY – THE MONTHLY TREAT",
                month: getSouthAfricanMonth(new Date()),
                active: settings.enabled,
                leaderboard
            });

        } catch (error) {
            console.error("Monthly Treat leaderboard error:", error);

            return res.status(500).json({
                error: "Unable to load the Monthly Treat leaderboard."
            });
        }
    });

    return router;
}

createMonthlyTreatRouter.createAdminRouter =
    createMonthlyTreatAdminRouter;

module.exports = createMonthlyTreatRouter;

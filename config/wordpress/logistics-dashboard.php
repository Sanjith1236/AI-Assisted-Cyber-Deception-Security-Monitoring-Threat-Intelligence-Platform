<?php
/**
 * Template Name: LogiTrans Global - Dashboard
 */
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LogiTrans Global - Shipment Tracking Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f0f2f5; }

        /* Top Navigation */
        .top-nav {
            background: #1a237e;
            color: white;
            padding: 0 30px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            height: 60px;
        }
        .logo { display: flex; align-items: center; gap: 10px; font-size: 22px; font-weight: bold; }
        .logo-icon { width: 40px; height: 40px; background: #ff6f00; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 20px; }
        .nav-links { display: flex; gap: 25px; }
        .nav-links a { color: #b0bec5; text-decoration: none; font-size: 14px; }
        .nav-links a:hover, .nav-links a.active { color: white; }
        .user-info { display: flex; align-items: center; gap: 15px; }
        .user-info .notif { position: relative; cursor: pointer; }
        .user-info .notif .badge { position: absolute; top: -5px; right: -5px; background: #f44336; color: white; font-size: 10px; padding: 2px 5px; border-radius: 10px; }
        .user-avatar { width: 35px; height: 35px; background: #ff6f00; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 14px; }

        /* Main Layout */
        .main-container { display: flex; min-height: calc(100vh - 60px); }

        /* Sidebar */
        .sidebar {
            width: 240px;
            background: #263238;
            color: white;
            padding: 20px 0;
        }
        .sidebar-section { padding: 10px 20px; font-size: 11px; color: #78909c; text-transform: uppercase; letter-spacing: 1px; }
        .sidebar a {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 20px;
            color: #b0bec5;
            text-decoration: none;
            font-size: 14px;
            transition: all 0.2s;
        }
        .sidebar a:hover, .sidebar a.active { background: #1a237e; color: white; }
        .sidebar a .icon { width: 20px; text-align: center; }

        /* Content Area */
        .content { flex: 1; padding: 30px; }

        /* Stats Cards */
        .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 30px; }
        .stat-card {
            background: white;
            border-radius: 10px;
            padding: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.08);
        }
        .stat-card .label { color: #78909c; font-size: 13px; margin-bottom: 8px; }
        .stat-card .value { font-size: 28px; font-weight: bold; color: #1a237e; }
        .stat-card .change { font-size: 12px; margin-top: 5px; }
        .stat-card .change.up { color: #4caf50; }
        .stat-card .change.down { color: #f44336; }

        /* Shipment Tracking */
        .panel {
            background: white;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.08);
            margin-bottom: 20px;
        }
        .panel-header {
            padding: 15px 20px;
            border-bottom: 1px solid #e0e0e0;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .panel-header h3 { font-size: 16px; color: #1a237e; }
        .panel-body { padding: 20px; }

        /* Search Bar */
        .search-bar {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
        }
        .search-bar input {
            flex: 1;
            padding: 12px 15px;
            border: 1px solid #ddd;
            border-radius: 8px;
            font-size: 14px;
        }
        .search-bar button {
            padding: 12px 25px;
            background: #1a237e;
            color: white;
            border: none;
            border-radius: 8px;
            cursor: pointer;
            font-size: 14px;
        }
        .search-bar button:hover { background: #283593; }

        /* Table */
        table { width: 100%; border-collapse: collapse; }
        th { text-align: left; padding: 12px 15px; background: #f5f5f5; color: #546e7a; font-size: 12px; text-transform: uppercase; }
        td { padding: 12px 15px; border-bottom: 1px solid #f0f0f0; font-size: 14px; }
        tr:hover { background: #f8f9ff; }
        .status {
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 500;
        }
        .status.transit { background: #fff3e0; color: #e65100; }
        .status.delivered { background: #e8f5e9; color: #2e7d32; }
        .status.pending { background: #fce4ec; color: #c62828; }
        .status.processing { background: #e3f2fd; color: #1565c0; }

        /* Map Placeholder */
        .map-container {
            height: 300px;
            background: #e8eaf6;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #5c6bc0;
            font-size: 16px;
            position: relative;
            overflow: hidden;
        }
        .map-container::before {
            content: '';
            position: absolute;
            width: 100%;
            height: 100%;
            background: repeating-linear-gradient(
                0deg,
                transparent,
                transparent 30px,
                rgba(92, 107, 192, 0.1) 30px,
                rgba(92, 107, 192, 0.1) 31px
            ),
            repeating-linear-gradient(
                90deg,
                transparent,
                transparent 30px,
                rgba(92, 107, 192, 0.1) 30px,
                rgba(92, 107, 192, 0.1) 31px
            );
        }
        .map-dots {
            position: absolute;
            width: 100%;
            height: 100%;
        }
        .map-dot {
            position: absolute;
            width: 12px;
            height: 12px;
            background: #1a237e;
            border-radius: 50%;
            border: 2px solid white;
            box-shadow: 0 0 10px rgba(26, 35, 126, 0.5);
        }
        .map-dot::after {
            content: '';
            position: absolute;
            width: 24px;
            height: 24px;
            background: rgba(26, 35, 126, 0.2);
            border-radius: 50%;
            top: -8px;
            left: -8px;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0% { transform: scale(1); opacity: 1; }
            100% { transform: scale(2); opacity: 0; }
        }
        .map-dot.orange { background: #ff6f00; }
        .map-dot.orange::after { background: rgba(255, 111, 0, 0.2); }

        /* Quick Actions */
        .actions-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; }
        .action-btn {
            padding: 15px;
            background: #f5f5f5;
            border: none;
            border-radius: 8px;
            cursor: pointer;
            text-align: left;
            transition: all 0.2s;
        }
        .action-btn:hover { background: #e8eaf6; }
        .action-btn .action-icon { font-size: 24px; margin-bottom: 8px; }
        .action-btn .action-title { font-weight: 600; color: #1a237e; font-size: 14px; }
        .action-btn .action-desc { color: #78909c; font-size: 12px; margin-top: 4px; }

        /* Footer */
        .footer { text-align: center; padding: 20px; color: #90a4ae; font-size: 12px; border-top: 1px solid #e0e0e0; margin-top: 20px; }

        /* Two column layout */
        .grid-2 { display: grid; grid-template-columns: 2fr 1fr; gap: 20px; }

        /* Activity Feed */
        .activity-item { display: flex; gap: 12px; padding: 12px 0; border-bottom: 1px solid #f0f0f0; }
        .activity-item:last-child { border: none; }
        .activity-dot { width: 8px; height: 8px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; }
        .activity-dot.blue { background: #1a237e; }
        .activity-dot.green { background: #4caf50; }
        .activity-dot.orange { background: #ff6f00; }
        .activity-text { font-size: 13px; color: #37474f; }
        .activity-time { font-size: 11px; color: #90a4ae; margin-top: 3px; }

        /* Responsive */
        @media (max-width: 1024px) {
            .stats-grid { grid-template-columns: repeat(2, 1fr); }
            .grid-2 { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>

<!-- Top Navigation -->
<div class="top-nav">
    <div class="logo">
        <div class="logo-icon">&#9875;</div>
        LogiTrans Global
    </div>
    <div class="nav-links">
        <a href="#" class="active">Dashboard</a>
        <a href="#">Shipments</a>
        <a href="#">Fleet</a>
        <a href="#">Warehouses</a>
        <a href="#">Reports</a>
        <a href="#">Settings</a>
    </div>
    <div class="user-info">
        <div class="notif">&#128276;<span class="badge">3</span></div>
        <div class="user-avatar">JD</div>
        <span style="font-size:14px">John Doe</span>
    </div>
</div>

<div class="main-container">
    <!-- Sidebar -->
    <div class="sidebar">
        <div class="sidebar-section">Operations</div>
        <a href="#" class="active"><span class="icon">&#128200;</span> Dashboard</a>
        <a href="#"><span class="icon">&#128230;</span> Shipments</a>
        <a href="#"><span class="icon">&#128666;</span> Fleet Tracking</a>
        <a href="#"><span class="icon">&#127979;</span> Warehouses</a>
        <a href="#"><span class="icon">&#128188;</span> Orders</a>

        <div class="sidebar-section">Management</div>
        <a href="#"><span class="icon">&#128100;</span> Customers</a>
        <a href="#"><span class="icon">&#128176;</span> Billing</a>
        <a href="#"><span class="icon">&#128202;</span> Reports</a>
        <a href="#"><span class="icon">&#128221;</span> Documents</a>

        <div class="sidebar-section">System</div>
        <a href="#"><span class="icon">&#9881;</span> Settings</a>
        <a href="#"><span class="icon">&#128274;</span> Security</a>
        <a href="#"><span class="icon">&#128187;</span> API Access</a>
        <a href="#"><span class="icon">&#128221;</span> Audit Logs</a>
    </div>

    <!-- Main Content -->
    <div class="content">
        <!-- Stats -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Active Shipments</div>
                <div class="value">2,847</div>
                <div class="change up">+12.5% from last month</div>
            </div>
            <div class="stat-card">
                <div class="label">In Transit</div>
                <div class="value">1,203</div>
                <div class="change up">+8.2% from last month</div>
            </div>
            <div class="stat-card">
                <div class="label">Delivered Today</div>
                <div class="value">342</div>
                <div class="change up">+15.3% from yesterday</div>
            </div>
            <div class="stat-card">
                <div class="label">Revenue (MTD)</div>
                <div class="value">$1.2M</div>
                <div class="change down">-3.1% from last month</div>
            </div>
        </div>

        <!-- Search -->
        <div class="search-bar">
            <input type="text" placeholder="Track shipment by ID (e.g., LT-2024-78542)">
            <button>Track</button>
            <button style="background:#ff6f00">+ New Shipment</button>
        </div>

        <!-- Map + Activity -->
        <div class="grid-2">
            <div class="panel">
                <div class="panel-header">
                    <h3>Fleet Overview - Live Map</h3>
                    <span style="color:#4caf50;font-size:13px">&#9679; 847 Vehicles Active</span>
                </div>
                <div class="panel-body">
                    <div class="map-container">
                        <div class="map-dots">
                            <div class="map-dot" style="top:30%;left:20%"></div>
                            <div class="map-dot orange" style="top:45%;left:35%"></div>
                            <div class="map-dot" style="top:25%;left:55%"></div>
                            <div class="map-dot" style="top:60%;left:70%"></div>
                            <div class="map-dot orange" style="top:40%;left:85%"></div>
                            <div class="map-dot" style="top:70%;left:45%"></div>
                        </div>
                        &#127758; Live Fleet Tracking
                    </div>
                </div>
            </div>

            <div class="panel">
                <div class="panel-header">
                    <h3>Quick Actions</h3>
                </div>
                <div class="panel-body">
                    <div class="actions-grid">
                        <button class="action-btn">
                            <div class="action-icon">&#128230;</div>
                            <div class="action-title">Create Shipment</div>
                            <div class="action-desc">Start a new shipment</div>
                        </button>
                        <button class="action-btn">
                            <div class="action-icon">&#128247;</div>
                            <div class="action-title">Scan Barcode</div>
                            <div class="action-desc">Quick package scan</div>
                        </button>
                        <button class="action-btn">
                            <div class="action-icon">&#128196;</div>
                            <div class="action-title">Generate Label</div>
                            <div class="action-desc">Print shipping labels</div>
                        </button>
                        <button class="action-btn">
                            <div class="action-icon">&#128202;</div>
                            <div class="action-title">Run Report</div>
                            <div class="action-desc">Analytics & reports</div>
                        </button>
                    </div>
                </div>
            </div>
        </div>

        <!-- Recent Shipments Table -->
        <div class="panel">
            <div class="panel-header">
                <h3>Recent Shipments</h3>
                <a href="#" style="color:#1a237e;text-decoration:none;font-size:13px">View All &#8594;</a>
            </div>
            <div class="panel-body">
                <table>
                    <thead>
                        <tr>
                            <th>Shipment ID</th>
                            <th>Origin</th>
                            <th>Destination</th>
                            <th>Status</th>
                            <th>ETA</th>
                            <th>Weight</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>LT-2024-78542</strong></td>
                            <td>Los Angeles, CA</td>
                            <td>New York, NY</td>
                            <td><span class="status transit">In Transit</span></td>
                            <td>Sep 22, 2026</td>
                            <td>2,450 kg</td>
                        </tr>
                        <tr>
                            <td><strong>LT-2024-78541</strong></td>
                            <td>Shanghai, CN</td>
                            <td>Long Beach, CA</td>
                            <td><span class="status processing">Processing</span></td>
                            <td>Sep 28, 2026</td>
                            <td>18,200 kg</td>
                        </tr>
                        <tr>
                            <td><strong>LT-2024-78540</strong></td>
                            <td>Chicago, IL</td>
                            <td>Dallas, TX</td>
                            <td><span class="status delivered">Delivered</span></td>
                            <td>Sep 18, 2026</td>
                            <td>890 kg</td>
                        </tr>
                        <tr>
                            <td><strong>LT-2024-78539</strong></td>
                            <td>Hamburg, DE</td>
                            <td> Newark, NJ</td>
                            <td><span class="status transit">In Transit</span></td>
                            <td>Sep 25, 2026</td>
                            <td>12,800 kg</td>
                        </tr>
                        <tr>
                            <td><strong>LT-2024-78538</strong></td>
                            <td>Mumbai, IN</td>
                            <td>Dubai, UAE</td>
                            <td><span class="status pending">Pending</span></td>
                            <td>Sep 30, 2026</td>
                            <td>5,600 kg</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Activity Feed -->
        <div class="panel">
            <div class="panel-header">
                <h3>Recent Activity</h3>
            </div>
            <div class="panel-body">
                <div class="activity-item">
                    <div class="activity-dot green"></div>
                    <div>
                        <div class="activity-text">Shipment <strong>LT-2024-78540</strong> delivered to Dallas, TX</div>
                        <div class="activity-time">2 minutes ago</div>
                    </div>
                </div>
                <div class="activity-item">
                    <div class="activity-dot blue"></div>
                    <div>
                        <div class="activity-text">New shipment <strong>LT-2024-78542</strong> created by John Doe</div>
                        <div class="activity-time">15 minutes ago</div>
                    </div>
                </div>
                <div class="activity-item">
                    <div class="activity-dot orange"></div>
                    <div>
                        <div class="activity-text">Route deviation alert for vehicle <strong>TRK-1847</strong></div>
                        <div class="activity-time">32 minutes ago</div>
                    </div>
                </div>
                <div class="activity-item">
                    <div class="activity-dot green"></div>
                    <div>
                        <div class="activity-text">Customs clearance completed for <strong>LT-2024-78539</strong></div>
                        <div class="activity-time">1 hour ago</div>
                    </div>
                </div>
            </div>
        </div>

        <div class="footer">
            &copy; 2026 LogiTrans Global Inc. | Internal Use Only | Unauthorized Access is Monitored and Logged
        </div>
    </div>
</div>

</body>
</html>

// Charts.js - Chart utilities for Cybersecurity Dashboard

// Initialize Chart.js with custom theme
Chart.defaults.color = '#999999';
Chart.defaults.borderColor = 'rgba(0, 212, 255, 0.1)';
Chart.defaults.font.family = "'Segoe UI', Tahoma, Geneva, Verdana, sans-serif";

const chartColors = {
    blue: '#00d4ff',
    red: '#ff0040',
    green: '#00ff88',
    yellow: '#ffaa00',
    purple: '#9900ff',
    orange: '#ff6600'
};

/**
 * Create a line chart
 */
function createLineChart(ctx, label, data, labels) {
    return new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: label,
                data: data,
                borderColor: chartColors.blue,
                backgroundColor: 'rgba(0, 212, 255, 0.1)',
                borderWidth: 3,
                fill: true,
                tension: 0.4,
                pointRadius: 5,
                pointBackgroundColor: chartColors.blue,
                pointBorderColor: '#0a0e27',
                pointBorderWidth: 2,
                pointHoverRadius: 7,
                pointHoverBackgroundColor: chartColors.green
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: {
                        color: '#e0e0e0',
                        font: { size: 12, weight: 'bold' }
                    }
                }
            },
            scales: {
                y: {
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                },
                x: {
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                }
            }
        }
    });
}

/**
 * Create a bar chart
 */
function createBarChart(ctx, label, data, labels, colors = null) {
    if (!colors) {
        colors = [chartColors.blue, chartColors.green, chartColors.yellow, chartColors.red, chartColors.purple, chartColors.orange];
    }
    
    return new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: label,
                data: data,
                backgroundColor: colors.slice(0, data.length),
                borderColor: colors.slice(0, data.length),
                borderWidth: 2,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: {
                        color: '#e0e0e0',
                        font: { size: 12, weight: 'bold' }
                    }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                },
                x: {
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                }
            }
        }
    });
}

/**
 * Create a doughnut chart
 */
function createDoughnutChart(ctx, label, data, labels) {
    const colors = [chartColors.green, chartColors.red, chartColors.yellow, chartColors.blue];
    
    return new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                label: label,
                data: data,
                backgroundColor: colors.slice(0, data.length),
                borderColor: '#0a0e27',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#e0e0e0',
                        font: { size: 12, weight: 'bold' },
                        padding: 20
                    }
                }
            }
        }
    });
}

/**
 * Create a radar chart
 */
function createRadarChart(ctx, label, data, labels) {
    return new Chart(ctx, {
        type: 'radar',
        data: {
            labels: labels,
            datasets: [{
                label: label,
                data: data,
                borderColor: chartColors.blue,
                backgroundColor: 'rgba(0, 212, 255, 0.2)',
                borderWidth: 2,
                pointRadius: 4,
                pointBackgroundColor: chartColors.blue,
                pointBorderColor: '#0a0e27',
                pointBorderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                r: {
                    grid: { color: 'rgba(0, 212, 255, 0.2)' },
                    ticks: { color: '#999999' }
                }
            },
            plugins: {
                legend: {
                    labels: {
                        color: '#e0e0e0',
                        font: { size: 12, weight: 'bold' }
                    }
                }
            }
        }
    });
}

/**
 * Create Model Performance Chart
 */
function createPerformanceChart(accuracy, precision, recall, f1Score, auc) {
    const ctx = document.getElementById('performanceChart');
    if (!ctx) return;
    
    return createRadarChart(
        ctx,
        'Model Performance Metrics',
        [accuracy, precision, recall, f1Score, auc],
        ['Accuracy', 'Precision', 'Recall', 'F1 Score', 'AUC']
    );
}

/**
 * Create Confusion Matrix Chart
 */
function createConfusionMatrixChart(tp, tn, fp, fn) {
    const ctx = document.getElementById('confusionChart');
    if (!ctx) return;
    
    return createBarChart(
        ctx,
        'Confusion Matrix',
        [tp, tn, fp, fn],
        ['True Positives', 'True Negatives', 'False Positives', 'False Negatives'],
        [chartColors.green, chartColors.blue, chartColors.red, chartColors.yellow]
    );
}

/**
 * Create Training Logs Chart
 */
function createTrainingChart(epochs, accuracies, losses) {
    const container = document.getElementById('trainingChartContainer');
    if (!container) return;
    
    const accuracyCtx = document.createElement('canvas');
    accuracyCtx.id = 'accuracyChart';
    container.appendChild(accuracyCtx);
    
    createLineChart(accuracyCtx, 'Training Accuracy', accuracies, epochs);
    
    const lossCtx = document.createElement('canvas');
    lossCtx.id = 'lossChart';
    lossCtx.style.marginTop = '30px';
    container.appendChild(lossCtx);
    
    createLineChart(lossCtx, 'Training Loss', losses, epochs);
}

/**
 * Create Predictions Distribution Chart
 */
function createPredictionsChart(threatLevels) {
    const ctx = document.getElementById('predictionsChart');
    if (!ctx) return;
    
    const counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0,
        'SAFE': 0
    };
    
    threatLevels.forEach(level => {
        if (counts[level] !== undefined) {
            counts[level]++;
        }
    });
    
    return createBarChart(
        ctx,
        'Threat Level Distribution',
        Object.values(counts),
        Object.keys(counts),
        [chartColors.red, chartColors.yellow, chartColors.orange, chartColors.blue, chartColors.green]
    );
}

/**
 * Create Model Accuracy Comparison
 */
function createModelComparison(modelNames, accuracies, precisions, recalls) {
    const ctx = document.getElementById('comparisonChart');
    if (!ctx) return;
    
    return new Chart(ctx, {
        type: 'bar',
        data: {
            labels: modelNames,
            datasets: [
                {
                    label: 'Accuracy',
                    data: accuracies,
                    backgroundColor: chartColors.blue,
                    borderColor: chartColors.blue,
                    borderWidth: 2
                },
                {
                    label: 'Precision',
                    data: precisions,
                    backgroundColor: chartColors.green,
                    borderColor: chartColors.green,
                    borderWidth: 2
                },
                {
                    label: 'Recall',
                    data: recalls,
                    backgroundColor: chartColors.yellow,
                    borderColor: chartColors.yellow,
                    borderWidth: 2
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: {
                        color: '#e0e0e0',
                        font: { size: 12, weight: 'bold' }
                    }
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    max: 100,
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                },
                x: {
                    grid: { color: 'rgba(0, 212, 255, 0.1)' },
                    ticks: { color: '#999999' }
                }
            }
        }
    });
}

/**
 * Update chart data
 */
function updateChart(chart, newData) {
    if (!chart || !chart.data.datasets) return;
    
    chart.data.datasets[0].data = newData;
    chart.update('none');
}

/**
 * Destroy chart instance
 */
function destroyChart(chart) {
    if (chart) {
        chart.destroy();
    }
}

/**
 * Create threat level indicator with color
 */
function getThreatColor(threatLevel) {
    const colors = {
        'CRITICAL': chartColors.red,
        'HIGH': chartColors.yellow,
        'MEDIUM': chartColors.orange,
        'LOW': chartColors.blue,
        'SAFE': chartColors.green
    };
    return colors[threatLevel] || chartColors.blue;
}

/**
 * Get threat level badge HTML
 */
function getThreatBadge(threatLevel) {
    const classList = {
        'CRITICAL': 'threat-critical',
        'HIGH': 'threat-high',
        'MEDIUM': 'threat-medium',
        'LOW': 'threat-low',
        'SAFE': 'threat-safe'
    };
    
    const badgeClass = classList[threatLevel] || 'threat-low';
    return `<span class="badge ${badgeClass}">${threatLevel}</span>`;
}

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        createLineChart,
        createBarChart,
        createDoughnutChart,
        createRadarChart,
        createPerformanceChart,
        createConfusionMatrixChart,
        createTrainingChart,
        createPredictionsChart,
        createModelComparison,
        updateChart,
        destroyChart,
        getThreatColor,
        getThreatBadge
    };
}

"""
Évaluation complète du modèle Isolation Forest
Données réelles : predictions_mixed.csv + parsed_mixed.csv
Courbes : Precision-Recall, ROC, Métriques vs Seuil, Frontières de décision 2D via PCA
"""

import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from mpl_toolkits.mplot3d import Axes3D          # noqa: F401
from sklearn.decomposition import PCA
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import (
    precision_recall_curve,
    roc_curve,
    auc,
    average_precision_score,
    roc_auc_score,
    f1_score,
    precision_score,
    recall_score,
)

# ──────────────────────────────────────────────
# 1. CHARGEMENT DES DONNÉES RÉELLES
# ──────────────────────────────────────────────

PRED_CSV   = "predictions_mixed.csv"
PARSED_CSV = "parsed_mixed.csv"

# Ordre exact des features utilisé à l'entraînement dans pipeline_isolation_forest.py
FEATURE_COLS = [
    "severity_num",      "vendor_enc",   "devtype_enc",
    "host_enc",          "hour_of_day",  "day_of_week",
    "is_business_hours", "ip_is_internal", "user_is_known",
    "cpu_value",         "mem_value",    "temp_value",
    "status_down",       "events_per_minute", "delta_since_last",
]

df_pred   = pd.read_csv(PRED_CSV)
df_parsed = pd.read_csv(PARSED_CSV)

# Vecteurs principaux
y_test_bin     = df_pred["is_anomaly"].values.astype(int)
scores_test    = df_pred["anomaly_score"].values.astype(float)
y_pred_bin     = df_pred["predicted_anomaly"].values.astype(int)

# Inversion du score : anomalie = score élevé (pour les courbes sklearn)
scores_anomaly = -scores_test

# ──────────────────────────────────────────────
# 2. FEATURES COMPLÈTES POUR LA VISUALISATION PCA
#    (encodage vendor / device_type / hostname)
# ──────────────────────────────────────────────

model      = joblib.load("model_isolation_forest.pkl")
scaler_viz = joblib.load("scaler.pkl")
le_vendor  = joblib.load("le_vendor.pkl")
le_devtype = joblib.load("le_devtype.pkl")
le_host    = joblib.load("le_host.pkl")

def safe_encode(le, series):
    known = set(le.classes_)
    return le.transform(series.apply(lambda x: x if x in known else le.classes_[0]))

df_parsed = df_parsed.copy()
df_parsed["vendor_enc"]  = safe_encode(le_vendor,  df_parsed["vendor"])
df_parsed["devtype_enc"] = safe_encode(le_devtype, df_parsed["device_type"])
df_parsed["host_enc"]    = safe_encode(le_host,    df_parsed["hostname"])

X_raw    = df_parsed[FEATURE_COLS].fillna(0).values
X_scaled = scaler_viz.transform(X_raw)

# Sous-ensemble test : 20 % final (cohérent avec le pipeline)
n_test     = int(len(X_scaled) * 0.20)
X_test     = X_scaled[-n_test:]
y_test_pca = y_test_bin[-n_test:]

# Contamination utilisée à l'entraînement
contamination = 0.04

# ──────────────────────────────────────────────
# 4. MÉTRIQUES GLOBALES
# ──────────────────────────────────────────────

roc_auc = roc_auc_score(y_test_bin, scores_anomaly)
ap      = average_precision_score(y_test_bin, scores_anomaly)
f1      = f1_score(y_test_bin, y_pred_bin)
prec    = precision_score(y_test_bin, y_pred_bin)
rec     = recall_score(y_test_bin, y_pred_bin)

print("=" * 45)
print(f"  Logs totaux   : {len(y_test_bin):,}")
print(f"  Normaux       : {(y_test_bin==0).sum():,}")
print(f"  Anomalies     : {(y_test_bin==1).sum():,}")
print("-" * 45)
print(f"  AUC-ROC       : {roc_auc:.4f}")
print(f"  Average Prec. : {ap:.4f}")
print(f"  F1-Score      : {f1:.4f}")
print(f"  Precision     : {prec:.4f}")
print(f"  Recall        : {rec:.4f}")
print("=" * 45)

# ──────────────────────────────────────────────
# 5. PCA → 2 composantes pour la visualisation
# ──────────────────────────────────────────────

pca = PCA(n_components=2)
X_test_2d = pca.fit_transform(X_test)
variance_explained = pca.explained_variance_ratio_.sum() * 100
print(f"\n  PCA variance expliquee : {variance_explained:.1f}%  ({len(FEATURE_COLS)} features)")

# ──────────────────────────────────────────────
# 6. TRACÉ DES 4 COURBES
# ──────────────────────────────────────────────

fig = plt.figure(figsize=(16, 12))
fig.suptitle(
    "Évaluation — Isolation Forest  |  Détection d'anomalies réseau",
    fontsize=15, fontweight="bold", y=0.98
)
gs = gridspec.GridSpec(2, 2, hspace=0.38, wspace=0.32)

COLOR_POS  = "#1a6fba"   # anomalies
COLOR_NEG  = "#2ca05a"   # normaux
COLOR_LINE = "#e05c30"

# ── 6a. COURBE PRECISION-RECALL ────────────────
ax1 = fig.add_subplot(gs[0, 0])
precision_vals, recall_vals, thresholds_pr = precision_recall_curve(y_test_bin, scores_anomaly)
ax1.plot(recall_vals, precision_vals, color=COLOR_LINE, lw=2, label=f"AP = {ap:.3f}")
ax1.fill_between(recall_vals, precision_vals, alpha=0.10, color=COLOR_LINE)
ax1.axhline(y=contamination, color="gray", linestyle="--", lw=1,
            label=f"Baseline ({contamination:.2f})")
ax1.set_xlabel("Rappel (Recall)", fontsize=11)
ax1.set_ylabel("Précision (Precision)", fontsize=11)
ax1.set_title("Precision-Recall Curve", fontsize=13, fontweight="bold")
ax1.legend(fontsize=10)
ax1.set_xlim([0, 1]); ax1.set_ylim([0, 1.05])
ax1.grid(alpha=0.25)

# ── 6b. COURBE ROC ─────────────────────────────
ax2 = fig.add_subplot(gs[0, 1])
fpr, tpr, _ = roc_curve(y_test_bin, scores_anomaly)
ax2.plot(fpr, tpr, color=COLOR_POS, lw=2, label=f"AUC = {roc_auc:.3f}")
ax2.fill_between(fpr, tpr, alpha=0.10, color=COLOR_POS)
ax2.plot([0, 1], [0, 1], "k--", lw=1, label="Aléatoire (AUC=0.5)")
ax2.set_xlabel("Taux de faux positifs (FPR)", fontsize=11)
ax2.set_ylabel("Taux de vrais positifs (TPR)", fontsize=11)
ax2.set_title("ROC Curve", fontsize=13, fontweight="bold")
ax2.legend(fontsize=10)
ax2.set_xlim([0, 1]); ax2.set_ylim([0, 1.05])
ax2.grid(alpha=0.25)

# ── 6c. MÉTRIQUES vs SEUIL ─────────────────────
ax3 = fig.add_subplot(gs[1, 0])
thresholds_safe = thresholds_pr  # len = len(precision_vals) - 1

f1_vals   = []
prec_vals = []
rec_vals  = []

for t in thresholds_safe:
    y_pred_t = (scores_anomaly >= t).astype(int)
    f1_vals.append(f1_score(y_test_bin, y_pred_t, zero_division=0))
    prec_vals.append(precision_score(y_test_bin, y_pred_t, zero_division=0))
    rec_vals.append(recall_score(y_test_bin, y_pred_t, zero_division=0))

ax3.plot(thresholds_safe, f1_vals,   color="#e05c30", lw=2,               label="F1-Score")
ax3.plot(thresholds_safe, prec_vals, color=COLOR_POS, lw=2, linestyle="--", label="Precision")
ax3.plot(thresholds_safe, rec_vals,  color=COLOR_NEG, lw=2, linestyle=":",  label="Recall")
ax3.axvline(x=0, color="gray", linestyle="--", lw=1, label="Seuil par défaut (0)")
ax3.set_xlabel("Seuil de décision (score d'anomalie)", fontsize=11)
ax3.set_ylabel("Score", fontsize=11)
ax3.set_title("Métriques vs Seuil", fontsize=13, fontweight="bold")
ax3.legend(fontsize=9)
ax3.set_ylim([0, 1.05])
ax3.grid(alpha=0.25)

# ── 6d. FRONTIÈRES DE DÉCISION VIA PCA ─────────
ax4 = fig.add_subplot(gs[1, 1])

# Grille dans l'espace PCA
x_min, x_max = X_test_2d[:, 0].min() - 0.5, X_test_2d[:, 0].max() + 0.5
y_min, y_max = X_test_2d[:, 1].min() - 0.5, X_test_2d[:, 1].max() + 0.5
xx, yy = np.meshgrid(
    np.linspace(x_min, x_max, 200),
    np.linspace(y_min, y_max, 200)
)

# Reprojection grille → espace scalé 15D via inverse PCA → score modèle
grid_2d  = np.c_[xx.ravel(), yy.ravel()]
grid_15d = np.clip(pca.inverse_transform(grid_2d), 0, 1)
Z        = model.decision_function(grid_15d).reshape(xx.shape)

ax4.contourf(xx, yy, Z, levels=20, cmap="RdYlGn", alpha=0.6)
ax4.contour(xx, yy, Z, levels=[0], colors="black", linewidths=1.5, linestyles="--")

# Points (sous-échantillon des normaux pour la lisibilité)
normal_mask  = y_test_pca == 0
anomaly_mask = y_test_pca == 1
idx_n = np.where(normal_mask)[0][::3]

ax4.scatter(X_test_2d[idx_n, 0], X_test_2d[idx_n, 1],
            c=COLOR_NEG, s=12, alpha=0.5, label="Normal", edgecolors="none")
ax4.scatter(X_test_2d[anomaly_mask, 0], X_test_2d[anomaly_mask, 1],
            c=COLOR_POS, s=30, alpha=0.85, label="Anomalie",
            edgecolors="black", linewidths=0.4, marker="^")

ax4.set_xlabel(f"PC1 ({pca.explained_variance_ratio_[0]*100:.1f}% var.)", fontsize=11)
ax4.set_ylabel(f"PC2 ({pca.explained_variance_ratio_[1]*100:.1f}% var.)", fontsize=11)
ax4.set_title(
    f"Frontières de décision (PCA 2D)\nVariance expliquée : {variance_explained:.1f}%",
    fontsize=13, fontweight="bold"
)
ax4.legend(fontsize=10)

sm = plt.cm.ScalarMappable(cmap="RdYlGn",
     norm=plt.Normalize(vmin=Z.min(), vmax=Z.max()))
sm.set_array([])
plt.colorbar(sm, ax=ax4, label="Score (+ = normal,  − = anomalie)", pad=0.01)

# ──────────────────────────────────────────────
# 7. FRONTIÈRES DE DÉCISION 3D (PCA 3 composantes)
# ──────────────────────────────────────────────

pca3      = PCA(n_components=3)
X_test_3d = pca3.fit_transform(X_test)
var3      = pca3.explained_variance_ratio_

# Scores du sous-ensemble test (20 % final)
scores_subset = scores_anomaly[-n_test:]

idx_n3 = np.where(y_test_pca == 0)[0][::3]   # 1 normal sur 3 pour la lisibilité
idx_a3 = np.where(y_test_pca == 1)[0]

fig3d = plt.figure(figsize=(13, 9))
fig3d.suptitle(
    "Frontières de décision 3D — Isolation Forest",
    fontsize=14, fontweight="bold"
)
ax3d = fig3d.add_subplot(111, projection="3d")

# Scatter normal (bleu) et anomalie (rouge)
ax3d.scatter(
    X_test_3d[idx_n3, 0], X_test_3d[idx_n3, 1], X_test_3d[idx_n3, 2],
    c=COLOR_NEG, alpha=0.25, s=8, label="Normal", edgecolors="none"
)
ax3d.scatter(
    X_test_3d[idx_a3, 0], X_test_3d[idx_a3, 1], X_test_3d[idx_a3, 2],
    c=COLOR_POS, alpha=0.75, s=22, label="Anomalie",
    edgecolors="black", linewidths=0.3, marker="^"
)

# Surface de décision à PC3 = moyenne (tranche représentative)
x3_vals = np.linspace(X_test_3d[:, 0].min(), X_test_3d[:, 0].max(), 60)
y3_vals = np.linspace(X_test_3d[:, 1].min(), X_test_3d[:, 1].max(), 60)
xx3, yy3 = np.meshgrid(x3_vals, y3_vals)
pc3_mean  = float(X_test_3d[:, 2].mean())
zz3_fixed = np.full(xx3.shape, pc3_mean)

grid3     = np.c_[xx3.ravel(), yy3.ravel(), zz3_fixed.ravel()]
grid3_15d = np.clip(pca3.inverse_transform(grid3), 0, 1)
Z3        = model.decision_function(grid3_15d).reshape(xx3.shape)

norm3   = plt.Normalize(vmin=Z3.min(), vmax=Z3.max())
colors3 = plt.cm.RdYlGn(norm3(Z3))
ax3d.plot_surface(
    xx3, yy3, zz3_fixed,
    facecolors=colors3, alpha=0.40,
    rstride=1, cstride=1, linewidth=0, antialiased=False
)

# Contour frontière (score = 0) projeté sur le sol
z_floor = X_test_3d[:, 2].min() - 0.3
ax3d.contour(
    xx3, yy3, Z3, levels=[0],
    colors="black", linewidths=1.5, linestyles="--",
    offset=z_floor, zdir="z"
)

ax3d.set_xlabel(f"PC1 ({var3[0]*100:.1f}%)", labelpad=8)
ax3d.set_ylabel(f"PC2 ({var3[1]*100:.1f}%)", labelpad=8)
ax3d.set_zlabel(f"PC3 ({var3[2]*100:.1f}%)", labelpad=8)
ax3d.set_title(
    f"Surface de décision à PC3 = moyenne\nVariance expliquée : {var3.sum()*100:.1f}%",
    fontsize=12, fontweight="bold"
)
ax3d.legend(loc="upper left", fontsize=10)

sm3 = plt.cm.ScalarMappable(cmap="RdYlGn", norm=norm3)
sm3.set_array([])
plt.colorbar(sm3, ax=ax3d, label="Score (+ = normal,  − = anomalie)",
             shrink=0.55, pad=0.08)

# ──────────────────────────────────────────────
# 8. SAUVEGARDE & AFFICHAGE
# ──────────────────────────────────────────────

plt.figure(fig.number)
plt.savefig("evaluation_isolation_forest.png", dpi=150, bbox_inches="tight")
fig3d.savefig("evaluation_3d.png", dpi=150, bbox_inches="tight")
print("\n  Figure 1 : evaluation_isolation_forest.png")
print("  Figure 2 : evaluation_3d.png")
plt.show()

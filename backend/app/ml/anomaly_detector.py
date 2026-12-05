"""AI/ML anomaly detection for forensic evidence.

Uses scikit-learn unsupervised models (Isolation Forest, Local Outlier Factor)
to flag anomalous database operations that may indicate tampering or
unauthorized activity.
"""

import joblib
import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
import os


class AnomalyDetector:
    """Detects anomalous forensic evidence records."""

    def __init__(self, model_type: str = "isolation_forest", contamination: float = 0.1):
        self.model_type = model_type
        self.contamination = contamination
        self.model = None
        self.scaler = StandardScaler()

    def detect_statistical_baseline(
        self,
        values: List[float],
        z_threshold: float = 2.5,
   ) -> Dict[str, Any]:
        """Detect outliers using statistical baseline (Z-score method).

        Computes the mean and standard deviation of the provided values,
        then identifies observations that deviate beyond the z-threshold.

        This is useful for establishing behavioral baselines from historical
        database activity and identifying deviations that may indicate
        suspicious activity.

        Args:
            values: List of numerical values (e.g., query count per hour,
                    retrieval volume, modification frequency).
            z_threshold: Number of standard deviations from the mean
                         considered anomalous (default: 2.5).

        Returns:
            Dictionary containing:
            - mean: The computed mean
            - std: The computed standard deviation
            - outliers: List of values exceeding the z-threshold
            - outlier_indices: Indices of the outlier values
            - z_scores: Corresponding Z-scores for all values
        """
        import numpy as np

        if not values:
            return {
                "mean": 0.0,
                "std": 0.0,
                "outliers": [],
                "outlier_indices": [],
                "z_scores": [],
            }

        arr = np.array(values, dtype=float)
        mean = float(np.mean(arr))
        std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0

        if std == 0:
            return {
                "mean": mean,
                "std": 0.0,
                "outliers": [],
                "outlier_indices": [],
                "z_scores": [0.0] * len(arr),
            }

        z_scores = [(x - mean) / std for x in arr]
        outlier_mask = [abs(z) > z_threshold for z in z_scores]
        outlier_indices = [i for i, is_outlier in enumerate(outlier_mask) if is_outlier]
        outliers = [arr[i] for i in outlier_indices]

        return {
            "mean": mean,
            "std": std,
            "outliers": outliers,
            "outlier_indices": outlier_indices,
            "z_scores": z_scores,
        }
        self._feature_columns: List[str] = []

    def _build_model(self):
        if self.model_type == "isolation_forest":
            self.model = IsolationForest(
                contamination=self.contamination, random_state=42, n_estimators=100
            )
        elif self.model_type == "lof":
            self.model = LocalOutlierFactor(
                n_neighbors=20, contamination=self.contamination
            )
        else:
            raise ValueError(f"Unsupported model type: {self.model_type}")

    def _featurize(self, records: List[Dict[str, Any]]) -> pd.DataFrame:
        """Convert evidence records into a numeric feature DataFrame."""
        df = pd.DataFrame(records)
        if df.empty:
            return df

        # Encode categorical features
        df = df.copy()
        for col in ["operation", "source_table"]:
            if col in df.columns:
                df[col + "_enc"] = df[col].astype("category").cat.codes

        # Numeric features
        feature_cols = []
        for col in ["operation_enc", "source_table_enc"]:
            if col in df.columns:
                feature_cols.append(col)

        # Add row count / data size as proxy features
        if "data" in df.columns:
            df["data_size"] = df["data"].apply(lambda x: len(str(x)))
            feature_cols.append("data_size")

        self._feature_columns = feature_cols
        return df[feature_cols].fillna(0)

    def fit(self, records: List[Dict[str, Any]]):
        """Fit the anomaly detector on historical evidence records."""
        X = self._featurize(records)
        if X.empty:
            return
        X_scaled = self.scaler.fit_transform(X)
        self._build_model()
        self.model.fit(X_scaled)

    def predict(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Predict anomaly scores for new evidence records."""
        X = self._featurize(records)
        if X.empty or self.model is None:
            return []

        X_scaled = self.scaler.transform(X)
        if self.model_type == "lof":
            # LOF requires fit_predict on the same data; here we use decision scores
            scores = -self.model.fit_predict(X_scaled)
        else:
            scores = self.model.decision_function(X_scaled)
            preds = self.model.predict(X_scaled)

        results = []
        for i, rec in enumerate(records):
            score = float(scores[i]) if i < len(scores) else 0.0
            is_anomaly = bool(preds[i] == -1) if self.model_type != "lof" else bool(scores[i] > 0)
            results.append(
                {
                    "evidence_id": rec.get("id", f"rec-{i}"),
                    "anomaly_score": score,
                    "is_anomaly": is_anomaly,
                    "reason": "Statistical outlier in operation pattern" if is_anomaly else None,
                }
            )
        return results

    def detect_with_adaptive_contamination(
        self, values: List[float], baseline_contamination: float = 0.1
    ) -> Dict[str, Any]:
        """Detect anomalies with adaptive contamination parameter.

        Adjusts the contamination parameter based on the data distribution:
        - If data has high variance, use higher contamination
        - If data is tightly clustered, use lower contamination
        - Returns both detection results and contamination analysis

        Args:
            values: List of numerical values to analyze
            baseline_contamination: Base contamination rate (default: 0.1)

        Returns:
            Dictionary with:
            - model_type: 'isolation_forest' or 'statistical'
            - effective_contamination: The contamination actually used
            - outliers: List of outlier values
            - outlier_count: Number of outliers detected
            - contamination_ratio: Outlier ratio in the data
            - analysis: Additional statistical analysis
        """
        import numpy as np

        if not values or len(values) < 3:
            return {
                "model_type": self.model_type,
                "effective_contamination": baseline_contamination,
                "outliers": [],
                "outlier_count": 0,
                "contamination_ratio": 0.0,
                "analysis": {},
            }

        arr = np.array(values, dtype=float)
        n = len(arr)

        # Analyze data distribution for adaptation
        mean = float(np.mean(arr))
        std = float(np.std(arr, ddof=1))
        median = float(np.median(arr))
        mad = float(np.median(np.abs(arr - median)))  # Median absolute deviation

        # Adapt contamination based on variance
        # Coefficient of variation
        cv = std / abs(mean) if mean != 0 else 1.0

        # If high variance, increase contamination; if low, decrease
        if cv > 1.0:
            effective_contamination = min(0.5, baseline_contamination * 2)
        elif cv > 0.5:
            effective_contamination = min(0.3, baseline_contamination * 1.5)
        else:
            effective_contamination = max(0.01, baseline_contamination * 0.8)

        # Use Isolation Forest with adapted contamination
        from sklearn.ensemble import IsolationForest

        # Reshape data for Isolation Forest
        X = arr.reshape(-1, 1)

        try:
            iso_model = IsolationForest(
                contamination=effective_contamination,
                random_state=42,
                n_estimators=100,
            )
            iso_labels = iso_model.fit_predict(X)
            outlier_indices = np.where(iso_labels == -1)[0]
            outlier_values = arr[outlier_indices]

            # Calculate additional analysis
            analysis: Dict[str, Any] = {
                "mean": mean,
                "std": std,
                "cv": round(cv, 4),
                "median": median,
                "mad": mad,
            }

            return {
                "model_type": "isolation_forest",
                "effective_contamination": effective_contamination,
                "outliers": outlier_values.tolist() if len(outlier_values) > 0 else [],
                "outlier_count": len(outlier_indices),
                "contamination_ratio": round(len(outlier_indices) / n, 4),
                "analysis": analysis,
            }

        except Exception as e:
            # Fallback to simple statistical detection
            z_scores = np.abs((arr - mean) / std) if std > 0 else np.zeros(n)
            z_threshold = 2.5  # Default Z-score threshold
            outlier_mask = z_scores > z_threshold
            outlier_indices = np.where(outlier_mask)[0]
            outlier_values = arr[outlier_indices]

            return {
                "model_type": "statistical_fallback",
                "effective_contamination": baseline_contamination,
                "outliers": outlier_values.tolist() if len(outlier_values) > 0 else [],
                "outlier_count": len(outlier_indices),
                "contamination_ratio": round(len(outlier_indices) / n, 4),
                "analysis": {
                    "mean": mean,
                    "std": std,
                    "z_threshold": z_threshold,
                    "max_z_score": float(np.max(z_scores)) if len(z_scores) > 0 else 0.0,
                },
            }
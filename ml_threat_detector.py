import pandas as pd

from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    precision_score,
    recall_score,
    f1_score
)


DATASET = "phishing_websites.csv"


def main():
    df = pd.read_csv(DATASET)

    print("Dataset shape before preprocessing:", df.shape)

    print("\nFirst five rows:")
    print(df.head())

    print("\nClass distribution:")
    print(df["label"].value_counts())

    # Remove rows containing missing values.
    before_null_drop = len(df)
    df = df.dropna()
    null_removed = before_null_drop - len(df)

    print(f"\nNull rows removed: {null_removed}")

    # Remove duplicate rows.
    before_duplicates = len(df)
    df = df.drop_duplicates()
    duplicates_removed = before_duplicates - len(df)

    print(f"Duplicate rows removed: {duplicates_removed}")
    print("Dataset shape after preprocessing:", df.shape)

    # Separate features and target.
    X = df.drop(columns=["label"])
    y = df["label"]

    print("\nFeature data types:")
    print(X.dtypes.value_counts())

    # 80/20 train-test split.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining samples:", len(X_train))
    print("Testing samples:", len(X_test))

    # -----------------------------
    # Random Forest
    # -----------------------------

    rf_model = RandomForestClassifier(random_state=42)

    rf_model.fit(X_train, y_train)

    rf_predictions = rf_model.predict(X_test)

    rf_accuracy = accuracy_score(y_test, rf_predictions)

    rf_precision = precision_score(
        y_test,
        rf_predictions,
        pos_label=-1
    )

    rf_recall = recall_score(
        y_test,
        rf_predictions,
        pos_label=-1
    )

    rf_f1 = f1_score(
        y_test,
        rf_predictions,
        pos_label=-1
    )

    print("\n" + "=" * 60)
    print("RANDOM FOREST RESULTS")
    print("=" * 60)

    print(f"Accuracy : {rf_accuracy:.4f}")
    print(f"Precision: {rf_precision:.4f}")
    print(f"Recall   : {rf_recall:.4f}")
    print(f"F1 Score : {rf_f1:.4f}")

    print("\nFull Classification Report:")
    print(classification_report(y_test, rf_predictions))

    # -----------------------------
    # Isolation Forest
    # -----------------------------

    # Isolation Forest accepts contamination values only up to 0.5.
    # We therefore cap the observed -1 class proportion at 0.5.
    anomaly_ratio = min(float((y_train == -1).mean()), 0.5)

    isolation_model = IsolationForest(
        contamination=anomaly_ratio,
        random_state=42
    )

    isolation_model.fit(X_train)

    isolation_predictions = isolation_model.predict(X_test)

    isolation_accuracy = accuracy_score(
        y_test,
        isolation_predictions
    )

    print("\n" + "=" * 60)
    print("ISOLATION FOREST RESULTS")
    print("=" * 60)

    print(
        f"Anomaly Detection Accuracy: "
        f"{isolation_accuracy:.4f}"
    )

    # -----------------------------
    # Model Comparison
    # -----------------------------

    print("\n" + "=" * 90)
    print("MODEL COMPARISON")
    print("=" * 90)

    print(
        f"{'Model':<22}"
        f"{'Accuracy':<12}"
        f"{'Precision':<12}"
        f"{'Recall':<12}"
        f"{'F1 Score':<12}"
        f"Notes"
    )

    print(
        f"{'Random Forest':<22}"
        f"{rf_accuracy:<12.4f}"
        f"{rf_precision:<12.4f}"
        f"{rf_recall:<12.4f}"
        f"{rf_f1:<12.4f}"
        f"Supervised classification"
    )

    print(
        f"{'Isolation Forest':<22}"
        f"{isolation_accuracy:<12.4f}"
        f"{'N/A':<12}"
        f"{'N/A':<12}"
        f"{'N/A':<12}"
        f"Unsupervised anomaly detection"
    )


if __name__ == "__main__":
    main()

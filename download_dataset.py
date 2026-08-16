from ucimlrepo import fetch_ucirepo

# Fetch the UCI Phishing Websites dataset
dataset = fetch_ucirepo(id=327)

X = dataset.data.features
y = dataset.data.targets

# Combine features and target into one DataFrame
df = X.copy()
df["label"] = y.iloc[:, 0]

# Save the dataset locally
df.to_csv("phishing_websites.csv", index=False)

print("Dataset downloaded successfully.")
print(f"Rows: {df.shape[0]}")
print(f"Columns: {df.shape[1]}")
print("\nFirst five rows:")
print(df.head())
print("\nClass distribution:")
print(df["label"].value_counts())

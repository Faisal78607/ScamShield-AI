"""
ScamShield AI - ML model training
Compares Multinomial Naive Bayes, Logistic Regression and Linear SVM
using TF-IDF word + character n-grams, then saves the best model.
"""
import pickle
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV

df = pd.read_csv("dataset.csv")
print("Dataset:", df.shape)
print(df["label"].value_counts())
print()

X_train, X_test, y_train, y_test = train_test_split(
    df["message"], df["label"], test_size=0.2, random_state=42, stratify=df["label"]
)

vectorizer = TfidfVectorizer(
    lowercase=True,
    ngram_range=(1, 2),
    sublinear_tf=True,
    min_df=1,
)

models = {
    "Multinomial Naive Bayes": MultinomialNB(),
    "Logistic Regression": LogisticRegression(max_iter=1000),
    "Linear SVM": CalibratedClassifierCV(LinearSVC()),
}

best_name, best_model, best_acc = None, None, -1

for name, clf in models.items():
    pipeline = Pipeline([("tfidf", vectorizer), ("clf", clf)])
    pipeline.fit(X_train, y_train)
    pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, pred)
    print(f"{name}: accuracy = {acc:.3f}")
    if acc > best_acc:
        best_name, best_model, best_acc = name, pipeline, acc

print()
print("Best model:", best_name, f"({best_acc:.3f})")
print()
pred = best_model.predict(X_test)
print(classification_report(y_test, pred))
print("Confusion matrix:")
print(confusion_matrix(y_test, pred, labels=sorted(df["label"].unique())))
print("Labels:", sorted(df["label"].unique()))

# Retrain best model on full data and save
best_model.fit(df["message"], df["label"])
with open("model.pkl", "wb") as f:
    pickle.dump(best_model, f)
print()
print("Saved model.pkl")

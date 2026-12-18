import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

src = open("evaluation_isolation_forest.py", encoding="utf-8").read()
src = src.replace("plt.show()", "pass")
exec(src)
print("DONE")

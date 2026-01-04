# train.py (toy)
import torch, torch.nn as nn, torch.optim as optim
import numpy as np
import joblib
import os

X = []
y = []
# benign
for _ in range(2000):
    v = np.random.beta(1,10) * 0.5
    il = np.random.randint(0,50)
    gas = np.random.randint(21000,100000)
    X.append([v, il, gas, 0])
    y.append(0)
# malicious
for _ in range(2000):
    v = 1 + np.random.random()*10
    il = np.random.randint(0,20)
    gas = np.random.randint(30000,500000)
    X.append([v, il, gas, 0])
    y.append(1)

X = torch.tensor(X, dtype=torch.float32)
y = torch.tensor(y, dtype=torch.float32).reshape(-1,1)

class Net(nn.Module):
    def __init__(self):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(4,64),
            nn.ReLU(),
            nn.Linear(64,32),
            nn.ReLU(),
            nn.Linear(32,1),
            nn.Sigmoid()
        )
    def forward(self,x): return self.net(x)

model = Net()
opt = optim.Adam(model.parameters(), lr=1e-3)
lossfn = nn.BCELoss()

for epoch in range(30):
    perm = torch.randperm(X.size(0))
    Xs = X[perm]; ys = y[perm]
    batch = 256
    total_loss=0
    for i in range(0, X.size(0), batch):
        xb = Xs[i:i+batch]; yb = ys[i:i+batch]
        opt.zero_grad()
        pred = model(xb)
        loss = lossfn(pred, yb)
        loss.backward(); opt.step()
        total_loss += loss.item()
    print("Epoch", epoch, "loss", total_loss)
os.makedirs(".", exist_ok=True)
torch.save(model.state_dict(), "model.pt")
print("Saved model.pt")

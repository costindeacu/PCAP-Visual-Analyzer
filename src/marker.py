
import tkinter as tk

MARKER = "Deacu Costin | costin.deacu@365.univ-ovidius.ro | P04"

root = tk.Tk()

# Fereastra nu are bara de titlu
root.overrideredirect(True)

# Ramane permanent deasupra celorlalte ferestre
root.attributes("-topmost", True)

# Pozitionare in coltul din stanga sus
root.geometry("+20+20")

# Textul markerului
label = tk.Label(
    root,
    text=MARKER,
    font=("Arial", 16, "bold"),
    fg="white",
    bg="#B00020",
    padx=10,
    pady=6
)

label.pack()

# ESC inchide markerul
root.bind("<Escape>", lambda event: root.destroy())

root.mainloop()

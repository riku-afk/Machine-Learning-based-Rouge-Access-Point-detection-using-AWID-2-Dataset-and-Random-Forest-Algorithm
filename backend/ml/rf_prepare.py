# backend/ml/rf_prepare.py

import os
import pandas as pd

# 155 features + 1 label (class)
AWID2_COLUMNS = [
    "frame.encap_type", "frame.len", "frame.cap_len", "frame.time_epoch",
    "radiotap.length", "radiotap.present.tsft", "radiotap.present.flags",
    "radiotap.present.rate", "radiotap.present.channel", "radiotap.present.fhss",
    "radiotap.present.dbm_antsignal", "radiotap.present.dbm_antnoise",
    "radiotap.present.lock_quality", "radiotap.present.tx_attenuation",
    "radiotap.present.db_tx_attenuation", "radiotap.present.tx_power",
    "radiotap.present.antenna", "radiotap.present.db_antsignal",
    "radiotap.present.db_antnoise", "radiotap.present.rxflags",
    "radiotap.present.xchannel", "radiotap.present.mcs", "radiotap.present.ampdu",
    "radiotap.present.vht", "radiotap.present.timestamp",
    "radiotap.flags", "radiotap.channel.freq", "radiotap.channel.flags",
    "radiotap.dbm_antsignal", "radiotap.dbm_antnoise",
    "wlan.fc.type_subtype", "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.ds",
    "wlan.fc.frag", "wlan.fc.retry", "wlan.fc.pwrmgt", "wlan.fc.moredata",
    "wlan.fc.protected", "wlan.fc.order", "wlan.duration", "wlan.ra", "wlan.da",
    "wlan.ta", "wlan.sa", "wlan.bssid", "wlan.frag", "wlan.seq", "wlan.addr",
    "wlan.addr_resolved", "wlan.addr_resolved2", "wlan.addr_resolved3",
    "wlan.fc", "wlan.fc_tree", "wlan.fc_tree2", "wlan.fc_tree3",
    "wlan.fc_tree4", "wlan.fc_tree5", "wlan.fc_tree6", "wlan.fc_tree7",
    "wlan.fc_tree8", "wlan.fc_tree9", "wlan.fc_tree10", "wlan.fc_tree11",
    "wlan.fc_tree12", "wlan.fc_tree13", "wlan.fc_tree14", "wlan.fc_tree15",
    "wlan.fc_tree16", "wlan.fc_tree17", "wlan.fc_tree18", "wlan.fc_tree19",
    "wlan.fc_tree20", "wlan.fc_tree21", "wlan.fc_tree22", "wlan.fc_tree23",
    "wlan.fc_tree24", "wlan.fc_tree25", "wlan.fc_tree26", "wlan.fc_tree27",
    "wlan.fc_tree28", "wlan.fc_tree29", "wlan.fc_tree30", "wlan.fc_tree31",
    "wlan.fc_tree32", "wlan.fc_tree33", "wlan.fc_tree34", "wlan.fc_tree35",
    "wlan.fc_tree36", "wlan.fc_tree37", "wlan.fc_tree38", "wlan.fc_tree39",
    "wlan.fc_tree40", "wlan.fc_tree41", "wlan.fc_tree42", "wlan.fc_tree43",
    "wlan.fc_tree44", "wlan.fc_tree45", "wlan.fc_tree46", "wlan.fc_tree47",
    "wlan.fc_tree48", "wlan.fc_tree49", "wlan.fc_tree50",
    "wlan.fc_tree51", "wlan.fc_tree52", "wlan.fc_tree53", "wlan.fc_tree54",
    "wlan.fc_tree55", "wlan.fc_tree56", "wlan.fc_tree57", "wlan.fc_tree58",
    "wlan.fc_tree59", "wlan.fc_tree60", "wlan.fc_tree61", "wlan.fc_tree62",
    "wlan.fc_tree63", "wlan.fc_tree64", "wlan.fc_tree65", "wlan.fc_tree66",
    "wlan.fc_tree67", "wlan.fc_tree68", "wlan.fc_tree69", "wlan.fc_tree70",
    "wlan.fc_tree71", "wlan.fc_tree72", "wlan.fc_tree73", "wlan.fc_tree74",
    "wlan.fc_tree75", "wlan.fc_tree76", "wlan.fc_tree77", "wlan.fc_tree78",
    "wlan.fc_tree79", "wlan.fc_tree80", "wlan.fc_tree81", "wlan.fc_tree82",
    "wlan.fc_tree83", "wlan.fc_tree84", "wlan.fc_tree85", "wlan.fc_tree86",
    "wlan.fc_tree87", "wlan.fc_tree88", "wlan.fc_tree89", "wlan.fc_tree90",
    "wlan.fc_tree91", "wlan.fc_tree92", "wlan.fc_tree93", "wlan.fc_tree94",
    "wlan.fc_tree95", "wlan.fc_tree96", "wlan.fc_tree97", "wlan.fc_tree98",
    "wlan.fc_tree99", "wlan.fc_tree100", "wlan.fc_tree101", "wlan.fc_tree102",
    "wlan.fc_tree103", "wlan.fc_tree104", "wlan.fc_tree105",
    "wlan.fc_tree106", "wlan.fc_tree107", "wlan.fc_tree108",
    "wlan.fc_tree109", "wlan.fc_tree110", "wlan.fc_tree111",
    "wlan.fc_tree112", "wlan.fc_tree113", "wlan.fc_tree114",
    "wlan.fc_tree115", "wlan.fc_tree116", "wlan.fc_tree117",
    "wlan.fc_tree118", "wlan.fc_tree119", "wlan.fc_tree120",
    "class"  # target label
]


def prepare_dataset(input_path: str, output_path: str):
    print(f"[INFO] Loading raw dataset: {input_path}")
    df = pd.read_csv(input_path, header=None, low_memory=False)

    print(f"[INFO] Loaded dataset with shape: {df.shape}")

    # Dynamic column naming
    n_cols = df.shape[1]
    dynamic_cols = [f"feature_{i}" for i in range(n_cols - 1)] + ["class"]
    df.columns = dynamic_cols

    # Replace missing values
    df.replace("?", pd.NA, inplace=True)

    # Force labels to string, then clean
    df["class"] = df["class"].astype(str).str.strip().str.lower()

    print("[INFO] Class distribution:")
    print(df["class"].value_counts())

    # Save cleaned dataset
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"[INFO] Saved cleaned dataset → {output_path}")


if __name__ == "__main__":
    prepare_dataset("data/datasets/1", "data/awid2_train_clean.csv")
    prepare_dataset("data/datatest/1", "data/awid2_test_clean.csv")
